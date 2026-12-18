// Vercel Serverless Function: the same actions the Muse runtime serves
// from server/src/actions.ts, backed by Postgres (DATABASE_URL) instead
// of the artifact's built-in SQLite database.
//
// The client is unchanged: it POSTs { action, args } to ./actions, which
// vercel.json rewrites to this function (/api/actions), and expects
// { data } on success or { error: "readable message" } on failure.
// Google sign-in verification and credit pricing are imported from
// server/src/shared.ts so both runtimes behave identically:
// Google-only sign-in, exactly 1,000 free credits once per Google
// account, generation priced at 8 credits per second.
//
// Environment variables (set in the Vercel project, never in code):
// - DATABASE_URL     Postgres connection string (required on Vercel).
// - GOOGLE_CLIENT_ID Google OAuth web client ID for Continue with Google.
//                    The live site origin must also be listed under
//                    Authorized JavaScript origins in Google Cloud.
// See DEPLOY-VERCEL.md for the full checklist.

import { z } from "zod";
import type { PoolClient } from "pg";
import {
  CREDITS_PER_SECOND,
  FREE_CREDITS,
  GOOGLE_CLIENT_ID_RE,
  hashSecret,
  verifyGoogleIdToken,
} from "../server/src/shared";
import { isDatabaseConfigured, query, withTransaction } from "./_db";
import { GenerationNotConnectedError, generatePreviewFrame, isGenerationConnected } from "./_preview";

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
  // No engine connected yet: say so before touching credits, rather than
  // deducting and refunding on every attempt. See api/_preview.ts.
  if (!isGenerationConnected()) {
    throw new GenerationNotConnectedError();
  }

  // Deduct first, refund automatically if generation fails. The account
  // row is locked and the balance re-checked inside the transaction so
  // concurrent generations cannot overspend.
  const { afterSpend, deductedFree, deductedPaid } = await withTransaction(async (client) => {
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
    const row = updated.rows[0];
    if (!row) throw new Error("Could not deduct credits. Try again.");
    return { afterSpend: row, deductedFree: free, deductedPaid: paid };
  });

  // Reference image, stored as owned bytes in Postgres (api/media.ts
  // serves it back under an unguessable key).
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

  let previewBlobKey: string | null = null;
  let error: string | null = null;
  try {
    const frame = await generatePreviewFrame({
      prompt: args.prompt, style: args.style, aspect: args.aspect,
    });
    previewBlobKey = await storeMedia(account.id, "preview", frame.bytes, frame.contentType);
  } catch (e) {
    error = e instanceof Error ? e.message : "Preview generation failed.";
  }

  let finalAccount = afterSpend;
  if (error) {
    finalAccount = await withTransaction(async (client) => {
      const refunded = await client.query<AccountRow>(
        "UPDATE accounts SET free_credits = free_credits + $1::int, paid_credits = paid_credits + $2::int WHERE id = $3 RETURNING *",
        [deductedFree, deductedPaid, account.id],
      );
      await client.query(
        "INSERT INTO ledger (account_id, kind, credits, note) VALUES ($1, 'refund', $2, $3)",
        [account.id, cost, "Automatic refund — generation failed, credits returned"],
      );
      return refunded.rows[0] ?? afterSpend;
    });
  }

  const inserted = await query<JobRow>(
    `INSERT INTO jobs
       (account_id, kind, prompt, duration_sec, language, aspect, style,
        cost_credits, status, preview_blob_key, preview_url,
        reference_blob_key, reference_url, scenes, error)
     VALUES ($1, 'clip', $2, $3, $4, $5, $6, $7, $8, $9, NULL, $10, NULL, NULL, $11)
     RETURNING *`,
    [
      account.id, args.prompt, args.durationSec, args.language, args.aspect,
      args.style, cost, error ? "failed_refunded" : "preview_ready",
      previewBlobKey, referenceBlobKey, error,
    ],
  );
  const job = inserted[0];
  if (!job) throw new Error("Generation finished but the job could not be saved.");
  return { job: toJob(job), account: toAccount(finalAccount) };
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
    return { jobs: rows.map(toJob) };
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
