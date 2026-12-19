// Vercel Serverless Function: the same actions the Muse runtime serves
// from server/src/actions.ts, backed by Postgres (DATABASE_URL) instead
// of the artifact's built-in SQLite database.
//
// The client is unchanged: it POSTs { action, args } to ./actions, which
// vercel.json rewrites to this function (/api/actions), and expects
// { data } on success or { error: "readable message" } on failure.
//
// IMPORTANT: this file is fully self-contained — it has NO local imports.
// Vercel's builder compiles only the endpoint files in api/ and does not
// bundle local .ts helper modules, so any "./_shared" / "./_db" /
// "./_preview" import fails at runtime with "Cannot find module". The
// shared helpers, Postgres access and preview-frame stub that used to
// live in api/_shared.ts, api/_db.ts and api/_preview.ts are inlined
// below. Keep them in sync with server/src/shared.ts (credit pricing and
// Google sign-in) and db/postgres.sql (the Postgres DDL).
//
// Environment variables (set in the Vercel project, never in code):
// - DATABASE_URL       Postgres connection string (required on Vercel).
// - GOOGLE_CLIENT_ID   Google OAuth web client ID for Continue with Google.
//                      The live site origin must also be listed under
//                      Authorized JavaScript origins in Google Cloud.
// - META_MODEL_API_KEY Muse Video 2 API key (api.meta.ai). No longer
//                      used for new generations: videos are now made
//                      manually by Rowan (see generateClip), so the
//                      site costs $0 in engine fees. The variable is
//                      left in place for any legacy Meta jobs.
// See DEPLOY-VERCEL.md for the full checklist.

import { z } from "zod";
import { Pool, type PoolClient, type QueryResultRow } from "pg";

// ---------- Inlined from api/_shared.ts (deleted) ----------
// Vercel's builder compiles only the endpoint files in api/ and does
// not bundle local .ts helper modules, so the shared helpers live in
// this file. Keep them in sync with server/src/shared.ts: the two
// runtimes must never drift on credit pricing or Google sign-in.
//
// Shared logic for both runtimes of this site:
//
// - In Muse, `server/src/actions.ts` runs these helpers against the
//   artifact's built-in database (ctx.db, SQLite) — that remains the
//   fallback and keeps working exactly as before.
// - On Vercel, this function runs them against Postgres via the
//   DATABASE_URL environment variable.
//
// Keep this section free of Muse SDK and database imports: only
// web-standard APIs (fetch, crypto.subtle, atob, TextEncoder) so it
// runs unchanged in both places. Credit pricing and Google sign-in
// verification live here so the two runtimes can never drift apart on
// money or auth.

// Credit pricing, from the Muse Video 2 API cost discussed with the owner:
// $0.08 per second of video, 1 credit = $0.01, so 8 credits per second.
// Every new account gets exactly 1,000 free credits, once per Google
// account. Sign-in is Google only — no email/password form, no
// verification code — because a Google account is already verified by
// Google, which is also what stops one person farming free credits with
// throwaway addresses.
const CREDITS_PER_SECOND = 8;
const FREE_CREDITS = 1000;

const GOOGLE_CLIENT_ID_RE = /^[A-Za-z0-9_-]+\.apps\.googleusercontent\.com$/;
const GOOGLE_ISSUERS = new Set(["accounts.google.com", "https://accounts.google.com"]);

async function hashSecret(salt: string, secret: string): Promise<string> {
  const data = new TextEncoder().encode(`${salt}:${secret}`);
  const digest = await crypto.subtle.digest("SHA-256", data);
  return Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, "0")).join("");
}

function orientationFor(aspect: string): "landscape" | "portrait" | "square" {
  if (aspect === "9:16") return "portrait";
  if (aspect === "1:1") return "square";
  return "landscape";
}

function nameFromEmail(email: string): string {
  const local = email.split("@")[0] ?? "";
  const cleaned = local.replace(/[._+-]+/g, " ").trim().slice(0, 80);
  return cleaned || "Creator";
}

type GoogleProfile = { sub: string; email: string; name: string; pictureUrl: string | null };

function base64UrlToBytes(value: string): Uint8Array {
  const padded = value.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(value.length / 4) * 4, "=");
  return Uint8Array.from(atob(padded), (c) => c.charCodeAt(0));
}

function decodeJwtPart(value: string): Record<string, unknown> {
  const parsed: unknown = JSON.parse(new TextDecoder().decode(base64UrlToBytes(value)));
  if (typeof parsed !== "object" || parsed === null) throw new Error("bad token");
  return parsed as Record<string, unknown>;
}

function checkClaims(claims: Record<string, unknown>, clientId: string): GoogleProfile {
  const iss = typeof claims.iss === "string" ? claims.iss : "";
  const aud = typeof claims.aud === "string" ? claims.aud : "";
  const exp = typeof claims.exp === "number" ? claims.exp : Number(claims.exp ?? 0);
  const sub = typeof claims.sub === "string" ? claims.sub : "";
  const email = typeof claims.email === "string" ? claims.email.trim().toLowerCase() : "";
  const emailVerified = claims.email_verified === true || claims.email_verified === "true";
  if (!GOOGLE_ISSUERS.has(iss)) throw new Error("That sign-in token was not issued by Google.");
  if (aud !== clientId) throw new Error("That Google sign-in was for a different website. Please try again.");
  if (!Number.isFinite(exp) || exp * 1000 < Date.now()) throw new Error("That Google sign-in expired. Please tap Continue with Google again.");
  if (!sub || !email) throw new Error("Google did not share an email address for this account.");
  if (!emailVerified) throw new Error("This Google account's email is not verified by Google yet, so it can't claim free credits.");
  const name = typeof claims.name === "string" && claims.name.trim() ? claims.name.trim().slice(0, 80) : nameFromEmail(email);
  const pictureUrl = typeof claims.picture === "string" && claims.picture.startsWith("https://") ? claims.picture : null;
  return { sub, email, name, pictureUrl };
}

// Verifies a Google ID token (the credential the "Continue with Google"
// button returns). Primary path: check the RS256 signature against
// Google's published keys (JWKS). Fallback, if that host is unreachable
// from this server: Google's tokeninfo endpoint, which validates the
// signature and expiry itself. Either way the audience, issuer, expiry and
// verified-email claims are checked here before any account is touched —
// a client-supplied email is never trusted on its own.
async function verifyGoogleIdToken(credential: string, clientId: string): Promise<GoogleProfile> {
  const parts = credential.split(".");
  const [headerPart, payloadPart, signaturePart] = parts;
  if (parts.length !== 3 || !headerPart || !payloadPart || !signaturePart) {
    throw new Error("Google sign-in failed. Please tap Continue with Google again.");
  }
  let header: Record<string, unknown>;
  let claims: Record<string, unknown>;
  try {
    header = decodeJwtPart(headerPart);
    claims = decodeJwtPart(payloadPart);
  } catch {
    throw new Error("Google sign-in failed. Please tap Continue with Google again.");
  }
  if (header.alg !== "RS256" || typeof header.kid !== "string") {
    throw new Error("Google sign-in failed. Please tap Continue with Google again.");
  }
  const profile = checkClaims(claims, clientId);

  let signatureChecked = false;
  try {
    const jwksRes = await fetch("https://www.googleapis.com/oauth2/v3/certs", {
      signal: AbortSignal.timeout(8000),
    });
    if (jwksRes.ok) {
      const jwks = (await jwksRes.json()) as { keys?: Record<string, unknown>[] };
      const jwk = (jwks.keys ?? []).find((k) => k.kid === header.kid);
      if (!jwk) throw new Error("unknown signing key");
      const key = await crypto.subtle.importKey(
        "jwk",
        jwk as never,
        { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
        false,
        ["verify"],
      );
      const valid = await crypto.subtle.verify(
        "RSASSA-PKCS1-v1_5",
        key,
        base64UrlToBytes(signaturePart).buffer as ArrayBuffer,
        new TextEncoder().encode(`${headerPart}.${payloadPart}`).buffer as ArrayBuffer,
      );
      if (!valid) throw new Error("Google sign-in could not be verified. Please try again.");
      signatureChecked = true;
    }
  } catch (e) {
    if (e instanceof Error && e.message.includes("could not be verified")) throw e;
    signatureChecked = false;
  }
  if (!signatureChecked) {
    const infoRes = await fetch("https://oauth2.googleapis.com/tokeninfo", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ id_token: credential }).toString(),
      signal: AbortSignal.timeout(8000),
    }).catch(() => null);
    if (!infoRes || !infoRes.ok) {
      throw new Error("Could not reach Google to verify the sign-in. Check your connection and try again.");
    }
    const info = (await infoRes.json()) as Record<string, unknown>;
    const verified = checkClaims(info, clientId);
    if (verified.sub !== profile.sub || verified.email !== profile.email) {
      throw new Error("Google sign-in could not be verified. Please try again.");
    }
  }
  return profile;
}

// ---------- Inlined from api/_db.ts (deleted) ----------
// Postgres access for the Vercel deployment. (Same no-local-imports
// constraint as above: this lives here instead of a helper module.)
//
// The site has two runtimes sharing one codebase:
// - Muse (fallback, unchanged): server/src/actions.ts on ctx.db (SQLite).
// - Vercel: this Serverless Function on Postgres, connected through
//   the DATABASE_URL environment variable.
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
    // Migrate databases created before the engine was wired: the jobs
    // columns the async flow needs, and the table finished MP4s live in.
    // ADD COLUMN IF NOT EXISTS is idempotent, so a fresh database (which
    // the DDL above already creates with these columns) is unaffected.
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

// ---------- Video fulfillment: manual (Rowan) + legacy Meta engine ----------
// New generations are made MANUALLY by Rowan (the owner's agent), not by
// the Meta Muse Video 2 engine — the owner cannot pay the engine's
// $0.08/sec cost, so the site now costs $0 in engine fees. generateClip
// queues the job (meta_status 'queued_manual') and returns immediately;
// Rowan picks it up, makes the video, and completes it by setting
// meta_status 'completed' with the finished MP4 (see storeVideoBytes).
// Credits are still deducted at queue time so the 1,000-credit balance
// stays the usage limit and users cannot spam unlimited videos.
//
// The Meta Model API helpers below (metaFetch, createMetaVideoJob,
// getMetaVideoJob, downloadMetaVideo, buildMetaPrompt) are kept for
// legacy jobs that were created against Meta before the switch —
// syncProcessingJobs still checks those (meta_status 'processing' with
// a meta_video_id). They are NOT called for new manual jobs, and
// generateClip makes zero Meta API calls. The META_MODEL_API_KEY
// environment variable is left in place; it is never logged.

const META_API_BASE = "https://api.meta.ai";
const META_MODEL = "muse-video-2.0";

function getMetaApiKey(): string | null {
  const key = process.env.META_MODEL_API_KEY?.trim() ?? "";
  return key.length > 0 ? key : null;
}

/** True: video creation is always available now, because Rowan makes
 * each video manually — it no longer depends on the Meta API key being
 * set in Vercel. The health check reports this as generationConnected. */
function isGenerationConnected(): boolean {
  return true;
}

class GenerationNotConnectedError extends Error {
  constructor() {
    super(
      "Video generation is not connected on this deployment yet, so no credits were charged. " +
        "Sign-in, credits and your library work — generation switches on once the video engine key is set up on the live site.",
    );
    this.name = "GenerationNotConnectedError";
  }
}

type MetaJobStatus = "processing" | "completed" | "failed";
type MetaJob = {
  videoId: string;
  status: MetaJobStatus;
  progress: number | null;
  videoUrl: string | null;
};

// One Meta API call. Redirects are refused (redirect: "manual"): the
// API must answer directly, because a redirect would carry the Bearer
// key to another host. The key is never written to a log or an error.
async function metaFetch(
  path: string,
  init: { method?: string; body?: unknown; timeoutMs?: number },
): Promise<Response> {
  const key = getMetaApiKey();
  if (!key) throw new GenerationNotConnectedError();
  return fetch(`${META_API_BASE}${path}`, {
    method: init.method ?? "GET",
    headers: {
      authorization: `Bearer ${key}`,
      ...(init.body !== undefined ? { "content-type": "application/json" } : {}),
    },
    body: init.body !== undefined ? JSON.stringify(init.body) : undefined,
    redirect: "manual",
    signal: AbortSignal.timeout(init.timeoutMs ?? 15000),
  });
}

// Reads a Meta error body into a short, user-readable message. Meta's
// own detail is only used when it is a short plain string; anything else
// becomes a generic message so no raw API payload ever reaches the user.
async function metaErrorMessage(res: Response): Promise<string> {
  let detail = "";
  try {
    const body = (await res.json()) as Record<string, unknown>;
    const err = body.error as Record<string, unknown> | string | undefined;
    if (typeof err === "string") detail = err;
    else if (err && typeof err.message === "string") detail = err.message;
    else if (typeof body.message === "string") detail = body.message;
  } catch {
    // Unreadable body: fall through to the status-based message.
  }
  if (res.status === 401 || res.status === 403) {
    return "The video engine rejected the site's key. The site owner needs to check the META_MODEL_API_KEY in Vercel.";
  }
  if (res.status === 429) {
    return "The video engine is busy right now. Please try again in a minute.";
  }
  if (detail && detail.length <= 200 && !detail.includes("\n")) {
    return `Video generation failed: ${detail}`;
  }
  return `Video generation failed (engine error ${res.status}). Please try again.`;
}

function rejectRedirect(res: Response): void {
  if (res.status >= 300 && res.status < 400) {
    throw new Error("The video engine redirected the request. Please try again.");
  }
}

// Creates a real render job on the Meta API and returns its video/job
// ID. Fast (the render itself runs on Meta's side) — this is what lets
// generateClip return immediately instead of waiting minutes.
async function createMetaVideoJob(args: {
  prompt: string;
  durationSec: number;
  aspect: string;
}): Promise<string> {
  let res: Response;
  try {
    res = await metaFetch("/v1/videos", {
      method: "POST",
      body: {
        model: META_MODEL,
        prompt: args.prompt,
        duration: args.durationSec,
        ratio: args.aspect,
        resolution: "720p",
      },
      timeoutMs: 30000,
    });
  } catch (e) {
    if (e instanceof GenerationNotConnectedError) throw e;
    throw new Error("Could not reach the video engine. Check your connection and try again.");
  }
  rejectRedirect(res);
  if (!res.ok) throw new Error(await metaErrorMessage(res));
  let body: unknown;
  try {
    body = await res.json();
  } catch {
    throw new Error("The video engine returned an unreadable response. Please try again.");
  }
  const obj = (body && typeof body === "object" ? body : {}) as Record<string, unknown>;
  const data = (obj.data && typeof obj.data === "object" ? obj.data : {}) as Record<string, unknown>;
  const id = [obj.id, obj.video_id, data.id, data.video_id].find(
    (v): v is string => typeof v === "string" && v.length > 0,
  );
  if (!id) throw new Error("The video engine did not return a job ID. Please try again.");
  return id;
}

// Looks for a directly playable MP4 URL in a Meta job response, under
// the field names the API is known to use. Returns null when there is
// none — then the MP4 is downloaded with the key instead.
function findMetaVideoUrl(...objs: Record<string, unknown>[]): string | null {
  const keys = ["url", "video_url", "download_url", "content_url", "mp4_url", "output_url"];
  for (const obj of objs) {
    for (const k of keys) {
      const v = obj[k];
      if (typeof v === "string" && v.startsWith("https://")) return v;
    }
    const nested = [obj.video, obj.output].find(
      (n): n is Record<string, unknown> => typeof n === "object" && n !== null,
    );
    if (nested) {
      for (const k of keys) {
        const v = nested[k];
        if (typeof v === "string" && v.startsWith("https://")) return v;
      }
    }
  }
  return null;
}

// Checks one Meta job. Any non-terminal state (queued, processing, …)
// is "processing"; only "completed" and the failure states are terminal.
// A network error throws so the caller can leave the job processing and
// retry on the next status check.
async function getMetaVideoJob(videoId: string): Promise<MetaJob> {
  let res: Response;
  try {
    res = await metaFetch(`/v1/videos/${encodeURIComponent(videoId)}`, { timeoutMs: 10000 });
  } catch {
    throw new Error("Could not reach the video engine to check the video status.");
  }
  rejectRedirect(res);
  if (!res.ok) throw new Error(await metaErrorMessage(res));
  let body: unknown;
  try {
    body = await res.json();
  } catch {
    throw new Error("The video engine returned an unreadable status.");
  }
  const obj = (body && typeof body === "object" ? body : {}) as Record<string, unknown>;
  const data = (obj.data && typeof obj.data === "object" ? obj.data : obj) as Record<string, unknown>;
  const rawStatus =
    (typeof data.status === "string" ? data.status : typeof obj.status === "string" ? obj.status : "").toLowerCase();
  let status: MetaJobStatus;
  if (rawStatus === "completed") status = "completed";
  else if (
    rawStatus === "failed" ||
    rawStatus === "error" ||
    rawStatus === "cancelled" ||
    rawStatus === "canceled"
  ) {
    status = "failed";
  } else {
    status = "processing";
  }
  const progressRaw = data.progress ?? obj.progress;
  const progress =
    typeof progressRaw === "number" && Number.isFinite(progressRaw)
      ? Math.max(0, Math.min(100, Math.round(progressRaw)))
      : null;
  return { videoId, status, progress, videoUrl: findMetaVideoUrl(obj, data) };
}

// Downloads a finished MP4 from the engine. Only used when the job
// response carries no directly playable URL — the bytes are then stored
// (see storeVideoBytes) and served from this site instead.
async function downloadMetaVideo(videoId: string): Promise<Uint8Array> {
  let res: Response;
  try {
    res = await metaFetch(`/v1/videos/${encodeURIComponent(videoId)}/content`, { timeoutMs: 45000 });
  } catch {
    throw new Error("Could not download the finished video from the engine.");
  }
  rejectRedirect(res);
  if (!res.ok) throw new Error(await metaErrorMessage(res));
  const buf = await res.arrayBuffer();
  if (buf.byteLength === 0) throw new Error("The engine returned an empty video file.");
  return new Uint8Array(buf);
}

// The user's prompt, with the chosen style and in-video language folded
// in as short hints so the render matches what the form asked for. The
// user's own words always come first and are never rewritten.
function buildMetaPrompt(prompt: string, style: string, language: string): string {
  const parts = [prompt.trim()];
  if (style.trim()) parts.push(`Style: ${style.trim()}.`);
  const lang = language.trim();
  if (lang && lang !== "English") {
    parts.push(
      lang === "No speech / music only"
        ? "No spoken dialogue; music only."
        : `Spoken language: ${lang}.`,
    );
  }
  return parts.join(" ");
}

const GOOGLE_CLIENT_ID_KEY = "google_client_id";

// ---------- Row shapes (Postgres) and API shapes (same as Muse) ----------

type AccountRow = {
  id: number;
  name: string;
  email: string;
  email_verified: boolean;
  google_sub: string | null;
  picture_url: string | null;
  free_credits: number;
  paid_credits: number;
};

type JobRow = {
  id: number;
  account_id: number;
  prompt: string;
  duration_sec: number;
  language: string;
  aspect: string;
  style: string;
  cost_credits: number;
  status: "preview_ready" | "failed_refunded";
  preview_blob_key: string | null;
  preview_url: string | null;
  reference_blob_key: string | null;
  reference_url: string | null;
  error: string | null;
  meta_video_id: string | null;
  meta_status: string | null;
  video_url: string | null;
  video_blob_key: string | null;
  progress: number | null;
  deducted_free: number;
  deducted_paid: number;
  created_at: Date | string;
};

function toAccount(row: AccountRow) {
  return {
    id: row.id,
    name: row.name,
    email: row.email,
    emailVerified: row.email_verified === true,
    pictureUrl: row.picture_url,
    freeCredits: row.free_credits,
    totalCredits: row.free_credits + row.paid_credits,
  };
}

function mediaUrl(key: string | null, fallback: string | null): string | null {
  return key ? `/api/media?key=${encodeURIComponent(key)}` : fallback;
}

function toJob(row: JobRow) {
  return {
    id: row.id,
    prompt: row.prompt,
    durationSec: row.duration_sec,
    language: row.language,
    aspect: row.aspect,
    style: row.style,
    costCredits: row.cost_credits,
    status: row.status,
    previewUrl: mediaUrl(row.preview_blob_key, row.preview_url),
    referenceUrl: mediaUrl(row.reference_blob_key, row.reference_url),
    // Finished MP4, once the job is completed: either the playable URL
    // stored with the job, or this site's media URL for the stored
    // bytes (see syncProcessingJobs / storeVideoBytes). Null while the
    // video is being made.
    videoUrl: row.video_url ?? mediaUrl(row.video_blob_key, null),
    // Manually queued jobs (meta_status 'queued_manual', made by Rowan)
    // are reported as 'processing' so the client shows them as rendering
    // (RENDERING · 0% with a progress bar) and keeps polling until the
    // finished video appears — the client only treats 'processing' as
    // in-progress. The database keeps the distinct 'queued_manual'
    // value so the fulfillment monitor can find these jobs.
    metaStatus: row.meta_status === "queued_manual" ? "processing" : row.meta_status,
    progress: row.progress,
    error: row.error,
    createdAt: row.created_at instanceof Date
      ? row.created_at.toISOString()
      : new Date(row.created_at).toISOString(),
  };
}

// ---------- Request schemas (mirror server/src/actions.ts) ----------

const schemas = {
  getAuthConfig: z.object({}),
  setGoogleClientId: z.object({
    clientId: z.string().trim().regex(GOOGLE_CLIENT_ID_RE, "That doesn't look like a Google OAuth client ID (it should end in .apps.googleusercontent.com).").max(200),
  }),
  signInWithGoogle: z.object({
    credential: z.string().trim().min(50).max(8192),
  }),
  signOut: z.object({ sessionToken: z.string().min(1).max(200) }),
  getAccount: z.object({ sessionToken: z.string().min(1).max(200) }),
  listJobs: z.object({ sessionToken: z.string().min(1).max(200) }),
  enhancePrompt: z.object({ prompt: z.string().trim().min(3).max(1000) }),
  generateClip: z.object({
    sessionToken: z.string().min(1).max(200),
    prompt: z.string().trim().min(3, "Describe your video first.").max(1500),
    durationSec: z.number().int().min(4).max(30),
    language: z.string().trim().min(1).max(40),
    aspect: z.enum(["16:9", "9:16", "1:1"]),
    style: z.string().trim().min(1).max(40),
    referenceImage: z.object({
      // Capped below the Muse limit: Vercel functions reject request
      // bodies over ~4.5 MB before this code runs, so fail readably here
      // instead of with a platform error page.
      dataBase64: z.string().max(4_000_000, "That reference image is too large for the live site. Please use an image under about 3 MB."),
      mimeType: z.string().max(60),
    }).nullable().default(null),
  }),
  deleteJob: z.object({ sessionToken: z.string().min(1).max(200), jobId: z.number().int().positive() }),
} as const;

type ActionName = keyof typeof schemas;
type Args<N extends ActionName> = z.infer<(typeof schemas)[N]>;

// ---------- Helpers ----------

async function getGoogleClientId(): Promise<string | null> {
  const fromEnv = process.env.GOOGLE_CLIENT_ID?.trim() ?? "";
  if (GOOGLE_CLIENT_ID_RE.test(fromEnv)) return fromEnv;
  if (!isDatabaseConfigured()) return null;
  const rows = await query<{ value: string }>(
    "SELECT value FROM app_settings WHERE key = $1 LIMIT 1",
    [GOOGLE_CLIENT_ID_KEY],
  );
  const value = rows[0]?.value.trim() ?? "";
  return GOOGLE_CLIENT_ID_RE.test(value) ? value : null;
}

// Every account action derives the account from an unguessable session
// token issued after a verified Google sign-in; a client-supplied account
// id is never trusted. (Same rule as the Muse runtime.)
async function requireAccount(sessionToken: string): Promise<AccountRow> {
  const rows = await query<AccountRow>(
    `SELECT a.* FROM sessions s JOIN accounts a ON a.id = s.account_id
     WHERE s.token = $1 LIMIT 1`,
    [sessionToken],
  );
  const account = rows[0];
  if (!account) throw new Error("Your session has expired. Please sign in with Google again.");
  if (account.email_verified !== true) {
    throw new Error("Sign in with Google to unlock your account and free credits.");
  }
  return account;
}

async function issueSession(client: PoolClient, accountId: number): Promise<string> {
  const token = `${crypto.randomUUID()}.${crypto.randomUUID()}`;
  await client.query("INSERT INTO sessions (token, account_id) VALUES ($1, $2)", [token, accountId]);
  return token;
}

// The 1,000 free credits are granted exactly once per account — the ledger
// row is the guard, so repeat Google sign-ins never re-grant them. Runs
// inside the sign-in transaction with the account row locked.
async function grantFreeCreditsOnce(client: PoolClient, account: AccountRow): Promise<AccountRow> {
  const grants = await client.query(
    "SELECT id FROM ledger WHERE account_id = $1 AND kind = 'free_grant' LIMIT 1",
    [account.id],
  );
  if (grants.rows[0]) return account;
  const updated = await client.query<AccountRow>(
    "UPDATE accounts SET free_credits = free_credits + $1::int WHERE id = $2 RETURNING *",
    [FREE_CREDITS, account.id],
  );
  await client.query(
    "INSERT INTO ledger (account_id, kind, credits, note) VALUES ($1, 'free_grant', $2, $3)",
    [account.id, FREE_CREDITS, "Welcome bonus — 1,000 free credits for a new Google account"],
  );
  return updated.rows[0] ?? account;
}

const IMAGE_CONTENT_TYPES = new Set(["image/jpeg", "image/png", "image/webp", "image/gif"]);

async function storeMedia(
  accountId: number,
  kind: "preview" | "reference",
  bytes: Uint8Array,
  contentType: string,
): Promise<string> {
  const key = `${crypto.randomUUID()}.${crypto.randomUUID()}`;
  const safeType = IMAGE_CONTENT_TYPES.has(contentType) ? contentType : "image/jpeg";
  await query(
    "INSERT INTO job_media (key, account_id, kind, content_type, data) VALUES ($1, $2, $3, $4, $5)",
    [key, accountId, kind, safeType, Buffer.from(bytes)],
  );
  return key;
}

// Finished MP4 bytes, stored in Postgres (job_videos) and served by
// api/media.ts under an unguessable key — the same capability-URL model
// as the preview images. Used only when the engine's job response
// carries no directly playable URL for the finished video.
async function storeVideoBytes(accountId: number, bytes: Uint8Array): Promise<string> {
  const key = `${crypto.randomUUID()}.${crypto.randomUUID()}`;
  await query(
    "INSERT INTO job_videos (key, account_id, content_type, data) VALUES ($1, $2, 'video/mp4', $3)",
    [key, accountId, Buffer.from(bytes)],
  );
  return key;
}

// Returns exactly what was deducted for a job (free first, then paid),
// so a refund never converts paid credits into free ones. The split is
// recorded on the job row at deduction time (deducted_free /
// deducted_paid); jobs created before that was recorded refund their
// full cost as free credits, which is what they were in practice.
async function refundCredits(
  client: PoolClient,
  job: JobRow,
  note: string,
): Promise<void> {
  const free = job.deducted_free ?? 0;
  const paid = job.deducted_paid ?? 0;
  const total = free + paid;
  if (total <= 0) return;
  await client.query(
    "UPDATE accounts SET free_credits = free_credits + $1::int, paid_credits = paid_credits + $2::int WHERE id = $3",
    [free, paid, job.account_id],
  );
  await client.query(
    "INSERT INTO ledger (account_id, kind, credits, note) VALUES ($1, 'refund', $2, $3)",
    [job.account_id, total, note],
  );
}

// ---------- Actions ----------

async function signInWithGoogle(args: Args<"signInWithGoogle">) {
  const clientId = await getGoogleClientId();
  if (!clientId) {
    throw new Error("Google sign-in isn't set up on this site yet. The site owner needs to add the Google client ID first.");
  }
  const profile = await verifyGoogleIdToken(args.credential, clientId);

  const attempt = () => withTransaction(async (client) => {
    const bySub = await client.query<AccountRow>(
      "SELECT * FROM accounts WHERE google_sub = $1 LIMIT 1 FOR UPDATE",
      [profile.sub],
    );
    let account = bySub.rows[0] ?? null;
    let isNewAccount = false;
    let grantCredits = false;

    if (!account) {
      const byEmail = await client.query<AccountRow>(
        "SELECT * FROM accounts WHERE email = $1 LIMIT 1 FOR UPDATE",
        [profile.email],
      );
      const existing = byEmail.rows[0] ?? null;
      if (existing) {
        if (existing.google_sub && existing.google_sub !== profile.sub) {
          throw new Error("This email is already linked to a different Google account. Sign in with that Google account instead.");
        }
        // Same inbox as an account from the email sign-up era: link it.
        // Google has verified the email, so an unverified leftover
        // becomes verified now and earns its one-time free credits.
        grantCredits = existing.email_verified !== true;
        const linked = await client.query<AccountRow>(
          `UPDATE accounts SET google_sub = $1, email_verified = TRUE,
             picture_url = COALESCE($2, picture_url),
             name = CASE WHEN name = '' THEN $3 ELSE name END
           WHERE id = $4 RETURNING *`,
          [profile.sub, profile.pictureUrl, profile.name, existing.id],
        );
        account = linked.rows[0] ?? existing;
      } else {
        const salt = crypto.randomUUID();
        const created = await client.query<AccountRow>(
          `INSERT INTO accounts
             (name, email, password_hash, salt, email_verified, google_sub, picture_url, free_credits, paid_credits)
           VALUES ($1, $2, $3, $4, TRUE, $5, $6, 0, 0) RETURNING *`,
          [
            profile.name,
            profile.email,
            // Unusable random password: Google is the only way in.
            await hashSecret(salt, crypto.randomUUID()),
            salt,
            profile.sub,
            profile.pictureUrl,
          ],
        );
        account = created.rows[0] ?? null;
        if (!account) throw new Error("Could not create your account. Please try again.");
        isNewAccount = true;
        grantCredits = true;
      }
    } else if (profile.pictureUrl && profile.pictureUrl !== account.picture_url) {
      const refreshed = await client.query<AccountRow>(
        "UPDATE accounts SET picture_url = $1 WHERE id = $2 RETURNING *",
        [profile.pictureUrl, account.id],
      );
      if (refreshed.rows[0]) account = refreshed.rows[0];
    }

    if (grantCredits) account = await grantFreeCreditsOnce(client, account);
    return {
      account: toAccount(account),
      sessionToken: await issueSession(client, account.id),
      isNewAccount,
    };
  });

  try {
    return await attempt();
  } catch (e) {
    // Two first sign-ins for the same Google account racing: the unique
    // constraint stops the second insert; retry once and it will find
    // the account the first one created (credits still granted once,
    // guarded by the ledger).
    if (typeof e === "object" && e !== null && "code" in e && e.code === "23505") {
      return attempt();
    }
    throw e;
  }
}

async function generateClip(args: Args<"generateClip">) {
  const account = await requireAccount(args.sessionToken);
  const cost = args.durationSec * CREDITS_PER_SECOND;

  if (account.free_credits + account.paid_credits < cost) {
    throw new Error(
      `Not enough credits: this ${args.durationSec}s clip costs ${cost} credits and you have ${(account.free_credits + account.paid_credits).toLocaleString()}. Shorten the clip to use fewer credits.`,
    );
  }
  // Manual fulfillment: no engine call is made here (the owner pays $0
  // in engine fees). The job is queued below for Rowan to make; credits
  // are deducted at queue time so the balance stays the usage limit.

  // Reference image, stored as owned bytes in Postgres (api/media.ts
  // serves it back under an unguessable key). Best-effort: a failed
  // store must not fail the generation. The image is kept with the job
  // for the library and for Rowan to use when making the video; it is
  // not sent to any engine.
  let referenceBlobKey: string | null = null;
  if (args.referenceImage) {
    try {
      const bytes = Buffer.from(args.referenceImage.dataBase64, "base64");
      referenceBlobKey = await storeMedia(
        account.id, "reference", bytes, args.referenceImage.mimeType || "image/jpeg",
      );
    } catch {
      referenceBlobKey = null;
    }
  }

  // Deduct and record the job in one transaction, so a deduction can
  // never exist without its job row (and vice versa). The account row is
  // locked and the balance re-checked inside the transaction so
  // concurrent generations cannot overspend. The job is recorded as
  // queued for manual creation (status preview_ready, meta_status
  // 'queued_manual', meta_video_id NULL, progress 0); Rowan picks it
  // up and completes it with the finished video. syncProcessingJobs
  // leaves queued_manual jobs alone (it only touches Meta jobs with
  // meta_status 'processing' and a meta_video_id).
  const { job, afterSpend } = await withTransaction(async (client) => {
    const locked = await client.query<AccountRow>(
      "SELECT * FROM accounts WHERE id = $1 FOR UPDATE",
      [account.id],
    );
    const current = locked.rows[0];
    if (!current) throw new Error("Account not found. Please sign in again.");
    if (current.free_credits + current.paid_credits < cost) {
      throw new Error(
        `Not enough credits: this ${args.durationSec}s clip costs ${cost} credits and you have ${(current.free_credits + current.paid_credits).toLocaleString()}. Shorten the clip to use fewer credits.`,
      );
    }
    const free = Math.min(current.free_credits, cost);
    const paid = cost - free;
    const updated = await client.query<AccountRow>(
      "UPDATE accounts SET free_credits = free_credits - $1::int, paid_credits = paid_credits - $2::int WHERE id = $3 RETURNING *",
      [free, paid, account.id],
    );
    await client.query(
      "INSERT INTO ledger (account_id, kind, credits, note) VALUES ($1, 'spend', $2, $3)",
      [account.id, -cost, `Clip — ${args.durationSec}s at ${CREDITS_PER_SECOND} credits/sec`],
    );
    const spent = updated.rows[0];
    if (!spent) throw new Error("Could not deduct credits. Try again.");
    const inserted = await client.query<JobRow>(
      `INSERT INTO jobs
         (account_id, kind, prompt, duration_sec, language, aspect, style,
          cost_credits, status, preview_blob_key, preview_url,
          reference_blob_key, reference_url, scenes, error,
          meta_video_id, meta_status, progress, deducted_free, deducted_paid)
       VALUES ($1, 'clip', $2, $3, $4, $5, $6, $7, 'preview_ready', NULL, NULL,
          $8, NULL, NULL, NULL, NULL, 'queued_manual', 0, $9, $10)
       RETURNING *`,
      [
        account.id, args.prompt, args.durationSec, args.language, args.aspect,
        args.style, cost, referenceBlobKey, free, paid,
      ],
    );
    const created = inserted.rows[0];
    if (!created) throw new Error("Your video was queued but the job could not be saved.");
    return { job: created, afterSpend: spent };
  });
  return { job: toJob(job), account: toAccount(afterSpend) };
}

// Checks every still-rendering job for one account against the engine
// and moves it forward: completed jobs get their finished video,
// failed jobs are refunded, and in-progress jobs get their progress
// updated. Best-effort by design — a failed check (engine unreachable,
// slow download, …) leaves the job processing so the next listJobs call
// retries it, and never fails the library listing itself.
async function syncProcessingJobs(accountId: number, rows: JobRow[]): Promise<void> {
  if (!isGenerationConnected()) return;
  const processing = rows.filter((r) => r.meta_status === "processing" && r.meta_video_id);
  if (processing.length === 0) return;
  await Promise.allSettled(
    processing.slice(0, 10).map(async (job) => {
      const metaVideoId = job.meta_video_id as string;
      let meta: MetaJob;
      try {
        meta = await getMetaVideoJob(metaVideoId);
      } catch {
        return;
      }
      if (meta.status === "processing") {
        if (meta.progress !== null && meta.progress !== job.progress) {
          await query("UPDATE jobs SET progress = $1 WHERE id = $2", [meta.progress, job.id]).catch(() => {});
        }
        return;
      }
      if (meta.status === "failed") {
        await withTransaction(async (client) => {
          await refundCredits(client, job, "Automatic refund — video generation failed, credits returned");
          await client.query(
            "UPDATE jobs SET status = 'failed_refunded', meta_status = 'failed', error = $1 WHERE id = $2",
            ["The video engine could not render this clip. Your credits were refunded automatically.", job.id],
          );
        }).catch(() => {});
        return;
      }
      // Completed: obtain the finished video. Prefer a playable URL the
      // engine returned; otherwise download the MP4 and store it here.
      let videoUrl: string | null = meta.videoUrl;
      let videoBlobKey: string | null = null;
      if (!videoUrl) {
        try {
          const bytes = await downloadMetaVideo(metaVideoId);
          videoBlobKey = await storeVideoBytes(accountId, bytes);
          videoUrl = `/api/media?key=${encodeURIComponent(videoBlobKey)}`;
        } catch {
          return;
        }
      }
      await query(
        "UPDATE jobs SET meta_status = 'completed', video_url = $1, video_blob_key = $2, progress = 100 WHERE id = $3",
        [videoUrl, videoBlobKey, job.id],
      ).catch(() => {});
    }),
  );
}

const handlers: { [N in ActionName]: (args: Args<N>) => Promise<unknown> } = {
  async getAuthConfig() {
    // Never fail the sign-in page over a database hiccup: the env var is
    // the primary source on Vercel, app_settings the fallback.
    try {
      return { googleClientId: await getGoogleClientId() };
    } catch {
      const fromEnv = process.env.GOOGLE_CLIENT_ID?.trim() ?? "";
      return { googleClientId: GOOGLE_CLIENT_ID_RE.test(fromEnv) ? fromEnv : null };
    }
  },

  async setGoogleClientId() {
    // On Vercel there is no owner session to authorize this with, and an
    // unguarded endpoint would let anyone hijack sign-in by pointing the
    // site at their own Google client. The client ID belongs in the
    // GOOGLE_CLIENT_ID environment variable instead. (In Muse the
    // owner-only setup panel still works as before.)
    throw new Error(
      "On the live site, Google sign-in is set with the GOOGLE_CLIENT_ID environment variable in Vercel. " +
        "Add it there and redeploy — no client secret is needed.",
    );
  },

  signInWithGoogle,

  async signOut(args) {
    await query("DELETE FROM sessions WHERE token = $1", [args.sessionToken]);
    return { ok: true };
  },

  async getAccount(args) {
    return { account: toAccount(await requireAccount(args.sessionToken)) };
  },

  async listJobs(args) {
    const account = await requireAccount(args.sessionToken);
    const rows = await query<JobRow>(
      "SELECT * FROM jobs WHERE account_id = $1 AND kind = 'clip' ORDER BY id DESC LIMIT 50",
      [account.id],
    );
    // Refresh any still-rendering jobs against the engine before
    // returning, so My Videos shows the finished video as soon as the
    // engine reports it. Best-effort: a failed check never fails the list.
    await syncProcessingJobs(account.id, rows).catch(() => {});
    const refreshed = await query<JobRow>(
      "SELECT * FROM jobs WHERE account_id = $1 AND kind = 'clip' ORDER BY id DESC LIMIT 50",
      [account.id],
    );
    return { jobs: refreshed.map(toJob) };
  },

  async enhancePrompt() {
    // Prompt rewriting runs on Muse's inference in the artifact runtime;
    // no model is connected on this deployment yet. Say so plainly rather
    // than faking an "improved" prompt.
    throw new Error(
      "Prompt improvement is not connected on this deployment yet. Your prompt still works as written — generation switches on once the video engine is set up on the live site.",
    );
  },

  generateClip,

  async deleteJob(args) {
    const account = await requireAccount(args.sessionToken);
    const rows = await query<JobRow>("SELECT * FROM jobs WHERE id = $1 LIMIT 1", [args.jobId]);
    const job = rows[0];
    if (!job || job.account_id !== account.id) throw new Error("Job not found.");
    await query("DELETE FROM jobs WHERE id = $1", [args.jobId]);
    const keys = [job.preview_blob_key, job.reference_blob_key].filter(
      (k): k is string => typeof k === "string" && k.length > 0,
    );
    if (keys.length > 0) {
      const placeholders = keys.map((_, i) => `$${i + 1}`).join(", ");
      await query(`DELETE FROM job_media WHERE key IN (${placeholders})`, keys);
    }
    if (job.video_blob_key) {
      await query("DELETE FROM job_videos WHERE key = $1", [job.video_blob_key]).catch(() => {});
    }
    return { ok: true };
  },
};

// ---------- HTTP layer (same protocol as the Muse action endpoint) ----------

function jsonResponse(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json", "cache-control": "no-store" },
  });
}

function errorResponse(e: unknown): Response {
  // Postgres/driver errors carry a code; never leak their raw text (it can
  // include hostnames and query details) to the browser.
  if (typeof e === "object" && e !== null && "code" in e && typeof e.code === "string") {
    console.error("database error", e);
    return jsonResponse(500, {
      error: "The database could not be reached. Please try again in a moment.",
    });
  }
  const message = e instanceof Error ? e.message : "";
  // The client shows single-line messages up to 500 chars as-is; anything
  // else becomes a plain retry message there, so keep ours readable.
  if (message && message.length <= 500 && !message.includes("\n")) {
    return jsonResponse(400, { error: message });
  }
  console.error("action error", e);
  return jsonResponse(500, { error: "Something went wrong. Please try again." });
}

export async function POST(request: Request): Promise<Response> {
  let body: { action?: unknown; args?: unknown };
  try {
    body = (await request.json()) as { action?: unknown; args?: unknown };
  } catch {
    return jsonResponse(400, { error: "That request could not be read. Please reload and try again." });
  }
  const action = typeof body.action === "string" ? body.action : "";
  if (!(action in schemas)) {
    return jsonResponse(400, { error: "That action is not available on this deployment." });
  }
  const name = action as ActionName;
  const parsed = schemas[name].safeParse(body.args ?? {});
  if (!parsed.success) {
    const issue = parsed.error.issues[0];
    const message = issue?.message && !issue.message.includes("\n")
      ? issue.message
      : "Please check the form and try again.";
    return jsonResponse(400, { error: message.slice(0, 500) });
  }
  try {
    const data = await handlers[name](parsed.data as never);
    return jsonResponse(200, { data });
  } catch (e) {
    return errorResponse(e);
  }
}

// Deployment health check: open /api/actions in a browser after deploying
// to confirm the database and Google sign-in are configured. Reports only
// booleans/status — never connection strings or IDs.
export async function GET(): Promise<Response> {
  const fromEnv = process.env.GOOGLE_CLIENT_ID?.trim() ?? "";
  let database: "connected" | "not_configured" | "error" = "not_configured";
  if (isDatabaseConfigured()) {
    try {
      await query("SELECT 1 AS ok");
      database = "connected";
    } catch (e) {
      console.error("health check database error", e);
      database = "error";
    }
  }
  return jsonResponse(200, {
    ok: database === "connected",
    runtime: "vercel",
    database,
    googleSignInConfigured: GOOGLE_CLIENT_ID_RE.test(fromEnv),
    generationConnected: isGenerationConnected(),
  });
}
