// Serves preview/reference image bytes stored in Postgres (job_media).
//
// In Muse these images live in ctx.blobs and the client gets a blob URL.
// On Vercel there is no blob store wired up, so api/actions.ts stores the
// bytes in Postgres under an unguessable key and hands the client
// /api/media?key=... — a capability URL with the same trust model as a
// blob URL: whoever holds the link can view that one image, and keys are
// two random UUIDs, so they cannot be guessed or enumerated.

import { Pool, type PoolClient, type QueryResultRow } from "pg";

// ---------- Inlined from api/_db.ts (deleted) ----------
// Vercel's builder compiles only the endpoint files in api/ and does
// not bundle local .ts helper modules, so the Postgres access lives in
// this file. Keep the DDL in sync with db/postgres.sql.
//
// Set DATABASE_URL in the Vercel project (Settings -> Environment
// Variables) to a Postgres connection string — a free Neon or Supabase
// database both work. Prefer the pooled connection string the provider
// gives you (Neon "-pooler" host, Supabase transaction pooler on port
// 6543): serverless functions open many short-lived instances, and the
// pooler is what keeps that from exhausting database connections.
//
// Tables are created automatically on first use (CREATE TABLE IF NOT
// EXISTS, see db/postgres.sql for the same DDL to run by hand), so a fresh
// empty database needs no manual migration step.

let pool: Pool | null = null;
let migrated: Promise<void> | null = null;

function isDatabaseConfigured(): boolean {
  return typeof process.env.DATABASE_URL === "string" && process.env.DATABASE_URL.trim().length > 0;
}

function getPool(): Pool {
  if (pool) return pool;
  const raw = process.env.DATABASE_URL?.trim();
  if (!raw) {
    throw new Error(
      "The database is not connected on this deployment yet (DATABASE_URL is not set in Vercel). " +
        "Add a Postgres DATABASE_URL environment variable and redeploy.",
    );
  }
  // Hosted Postgres (Neon, Supabase, ...) requires TLS. Recent pg versions
  // treat sslmode=require in the URL as full certificate verification,
  // which fails against some provider pooler certificates (Supabase's
  // pooler uses its own CA), so strip sslmode from the URL and configure
  // TLS explicitly, following libpq semantics:
  // - sslmode=verify-full / verify-ca in DATABASE_URL: verify the
  //   provider certificate (works with Neon; recommended there).
  // - sslmode=require / prefer / absent on a remote host: encrypted,
  //   provider cert accepted (the only option Supabase's pooler allows
  //   without pinning its CA certificate).
  // Local databases (localhost) usually have no TLS at all.
  let connectionString = raw;
  let ssl: { rejectUnauthorized: boolean } | undefined = { rejectUnauthorized: false };
  try {
    const url = new URL(raw);
    const sslmode = url.searchParams.get("sslmode") ?? "";
    url.searchParams.delete("sslmode");
    connectionString = url.toString();
    if (sslmode === "disable") {
      ssl = undefined;
    } else if (sslmode === "verify-full" || sslmode === "verify-ca") {
      ssl = { rejectUnauthorized: true };
    } else if (sslmode === "require" || sslmode === "prefer" || sslmode === "allow") {
      ssl = { rejectUnauthorized: false };
    } else if (["localhost", "127.0.0.1", "::1"].includes(url.hostname)) {
      // No explicit mode and a local database: plain connection.
      ssl = undefined;
    }
  } catch {
    // Not a parseable URL: hand it to pg as-is and let it report the error.
  }
  pool = new Pool({
    connectionString,
    ssl,
    // Small pool per function instance; the provider pooler does the rest.
    max: 3,
    idleTimeoutMillis: 10_000,
    connectionTimeoutMillis: 10_000,
  });
  return pool;
}

// Same tables as the Muse SQLite schema (server/src/schema.ts), in
// Postgres types, plus job_media: on Vercel there is no ctx.blobs, so
// preview/reference image bytes live in Postgres and are served by
// api/media.ts under an unguessable key (the capability-URL equivalent of
// a blob URL). Keep this DDL in sync with db/postgres.sql.
const POSTGRES_DDL = `
CREATE TABLE IF NOT EXISTS accounts (
  id INTEGER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  name TEXT NOT NULL,
  email TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  salt TEXT NOT NULL,
  email_verified BOOLEAN NOT NULL DEFAULT FALSE,
  google_sub TEXT UNIQUE,
  picture_url TEXT,
  free_credits INTEGER NOT NULL DEFAULT 0,
  paid_credits INTEGER NOT NULL DEFAULT 0,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS app_settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS ledger (
  id INTEGER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  account_id INTEGER NOT NULL REFERENCES accounts(id),
  kind TEXT NOT NULL CHECK (kind IN ('free_grant', 'spend', 'refund', 'test_purchase')),
  credits INTEGER NOT NULL,
  note TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS jobs (
  id INTEGER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  account_id INTEGER NOT NULL REFERENCES accounts(id),
  kind TEXT NOT NULL CHECK (kind IN ('clip', 'long')),
  prompt TEXT NOT NULL,
  duration_sec INTEGER NOT NULL,
  language TEXT NOT NULL,
  aspect TEXT NOT NULL,
  style TEXT NOT NULL,
  cost_credits INTEGER NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('preview_ready', 'failed_refunded')),
  preview_blob_key TEXT,
  preview_url TEXT,
  reference_blob_key TEXT,
  reference_url TEXT,
  scenes TEXT,
  error TEXT,
  meta_video_id TEXT,
  meta_status TEXT,
  video_url TEXT,
  video_blob_key TEXT,
  progress INTEGER,
  deducted_free INTEGER NOT NULL DEFAULT 0,
  deducted_paid INTEGER NOT NULL DEFAULT 0,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS sessions (
  token TEXT PRIMARY KEY,
  account_id INTEGER NOT NULL REFERENCES accounts(id),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS job_media (
  key TEXT PRIMARY KEY,
  account_id INTEGER NOT NULL REFERENCES accounts(id),
  kind TEXT NOT NULL CHECK (kind IN ('preview', 'reference')),
  content_type TEXT NOT NULL,
  data BYTEA NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS job_videos (
  key TEXT PRIMARY KEY,
  account_id INTEGER NOT NULL REFERENCES accounts(id),
  content_type TEXT NOT NULL,
  data BYTEA NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS jobs_account_id_idx ON jobs (account_id, id DESC);
CREATE INDEX IF NOT EXISTS ledger_account_id_idx ON ledger (account_id, id);
`;

async function runMigration(): Promise<void> {
  const client = await getPool().connect();
  try {
    await client.query("BEGIN");
    // Serialize concurrent cold starts so two instances cannot race the
    // CREATE TABLE statements. Transaction-scoped, so it also works
    // through transaction-mode poolers (Supabase port 6543).
    await client.query("SELECT pg_advisory_xact_lock(727271)");
    await client.query(POSTGRES_DDL);
    // Same migration as api/actions.ts (kept in sync): the jobs columns
    // the async engine flow needs. Idempotent on a fresh database.
    await client.query(`
      ALTER TABLE jobs ADD COLUMN IF NOT EXISTS meta_video_id TEXT;
      ALTER TABLE jobs ADD COLUMN IF NOT EXISTS meta_status TEXT;
      ALTER TABLE jobs ADD COLUMN IF NOT EXISTS video_url TEXT;
      ALTER TABLE jobs ADD COLUMN IF NOT EXISTS video_blob_key TEXT;
      ALTER TABLE jobs ADD COLUMN IF NOT EXISTS progress INTEGER;
      ALTER TABLE jobs ADD COLUMN IF NOT EXISTS deducted_free INTEGER NOT NULL DEFAULT 0;
      ALTER TABLE jobs ADD COLUMN IF NOT EXISTS deducted_paid INTEGER NOT NULL DEFAULT 0;
    `);
    await client.query("COMMIT");
  } catch (e) {
    await client.query("ROLLBACK").catch(() => {});
    throw e;
  } finally {
    client.release();
  }
}

async function ensureMigrated(): Promise<void> {
  if (!migrated) {
    migrated = runMigration().catch((e: unknown) => {
      // Let the next request retry instead of caching the failure for the
      // life of this function instance.
      migrated = null;
      throw e;
    });
  }
  await migrated;
}

async function query<T extends QueryResultRow = QueryResultRow>(
  text: string,
  params: unknown[] = [],
): Promise<T[]> {
  await ensureMigrated();
  const result = await getPool().query<T>(text, params as never[]);
  return result.rows;
}

async function withTransaction<T>(
  fn: (client: PoolClient) => Promise<T>,
): Promise<T> {
  await ensureMigrated();
  const client = await getPool().connect();
  try {
    await client.query("BEGIN");
    const value = await fn(client);
    await client.query("COMMIT");
    return value;
  } catch (e) {
    await client.query("ROLLBACK").catch(() => {});
    throw e;
  } finally {
    client.release();
  }
}

type MediaRow = { content_type: string; data: Buffer };

export async function GET(request: Request): Promise<Response> {
  const key = new URL(request.url).searchParams.get("key") ?? "";
  if (!key || key.length > 200) {
    return new Response("Not found", { status: 404 });
  }
  let row: MediaRow | undefined;
  try {
    const media = await query<MediaRow>(
      "SELECT content_type, data FROM job_media WHERE key = $1 LIMIT 1",
      [key],
    );
    row = media[0];
    if (!row) {
      // Finished MP4s live in job_videos (same capability-URL model).
      const videos = await query<MediaRow>(
        "SELECT content_type, data FROM job_videos WHERE key = $1 LIMIT 1",
        [key],
      );
      row = videos[0];
    }
  } catch (e) {
    console.error("media lookup error", e);
    return new Response("Media unavailable", { status: 500 });
  }
  if (!row) return new Response("Not found", { status: 404 });
  const data = new Uint8Array(row.data);
  const headers: Record<string, string> = {
    "content-type": row.content_type,
    "accept-ranges": "bytes",
    // Capability URL for one user's media: cache privately, never let
    // the bytes be sniffed or executed as a document.
    "cache-control": "private, max-age=86400",
    "x-content-type-options": "nosniff",
    "content-security-policy": "sandbox",
  };
  // Range support so a <video> element can seek through a finished MP4
  // (browsers request bytes=… for that); a plain full response is still
  // returned when no Range header is sent.
  const range = request.headers.get("range");
  if (range) {
    const m = /^bytes=(\d*)-(\d*)$/.exec(range.trim());
    if (m) {
      const total = data.length;
      let start = m[1] ? parseInt(m[1], 10) : 0;
      let end = m[2] ? parseInt(m[2], 10) : total - 1;
      if (Number.isNaN(start)) start = 0;
      if (Number.isNaN(end) || end >= total) end = total - 1;
      if (start <= end && start < total) {
        const chunk = data.slice(start, end + 1);
        return new Response(chunk, {
          status: 206,
          headers: {
            ...headers,
            "content-length": String(chunk.length),
            "content-range": `bytes ${start}-${end}/${total}`,
          },
        });
      }
    }
  }
  return new Response(data, {
    status: 200,
    headers: { ...headers, "content-length": String(data.length) },
  });
}
