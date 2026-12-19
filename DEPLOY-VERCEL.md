# Deploying VideoGen AI on Vercel

The site runs in two places from one codebase:

- **Muse (fallback, unchanged):** `server/src/actions.ts` on the artifact's
  built-in database (SQLite via `ctx.db`). Nothing about this changed.
- **Vercel:** `api/actions.ts` + `api/media.ts` as Serverless Functions on
  **Postgres via the `DATABASE_URL` environment variable**, serving the
  prebuilt client in `client/dist`. Google sign-in verification, credit
  pricing and the video engine are inlined into those two files (kept in
  sync with `server/src/shared.ts`), so behavior matches: Google-only
  sign-in, exactly 1,000 free credits once per Google account,
  generation priced at 8 credits per second.

Vercel project: `video-generator-ai-tool` (free tier), target address
`https://video-generator-ai-tool.vercel.app`.

## One-time setup

1. **Database (free):** create a Postgres database — Neon or Supabase free
   tier both work. Copy its **pooled** connection string (Neon: the
   `-pooler` host; Supabase: transaction pooler, port 6543). No manual
   schema step: tables are created automatically on first use
   (`db/postgres.sql` shows the same DDL if you want to inspect it).
2. **Environment variables** in the Vercel project
   (Settings → Environment Variables), for Production (and Preview if used):
   - `DATABASE_URL` — the pooled Postgres connection string. On Neon,
     append `?sslmode=verify-full` for full TLS certificate verification;
     Supabase's pooler certificate needs the default encrypted mode.
   - `GOOGLE_CLIENT_ID` — the same Google OAuth web client ID already saved
     on the Muse site (ends in `.apps.googleusercontent.com`; public ID,
     no client secret).
   - `META_MODEL_API_KEY` — the Muse Video 2 API key (Production +
     Preview). Without it, generation reports "not connected yet" and
     charges no credits. The key itself is never stored in this repo.
   See `.env.example`.
3. **Google Cloud:** add the live origin
   `https://video-generator-ai-tool.vercel.app` under **Authorized
   JavaScript origins** on that OAuth client. Authorized redirect URIs
   stays empty (popup sign-in). Without this step Google refuses sign-in
   on the live site even though it works in Muse.
4. **Deploy** the files listed below. `vercel.json` already sets:
   install only `api/` dependencies, serve `client/dist`, rewrite
   `/actions` → `/api/actions`, 60s function duration.
5. **Verify:** open `https://video-generator-ai-tool.vercel.app/api/actions`
   — it should report `"database": "connected"` and
   `"googleSignInConfigured": true`. Then open the site, sign in with
   Google (new account should show 1,000 credits), and check My Videos.

## Files to deploy

- `vercel.json`, `.vercelignore`
- `client/dist/` (prebuilt client — **rebuild the artifact in Muse before
  redeploying any client change**, or the live site keeps the old UI)
- `api/actions.ts`, `api/media.ts`, `api/package.json`, `api/tsconfig.json`
  (the two endpoint files are self-contained — Vercel does not bundle
  local helper modules, so there are no shared files under `api/`)
- `package.json` (harmless; its Muse-only `file:` dependencies are never
  installed on Vercel because `installCommand` only installs `api/`)

Do **not** deploy `app.db`, `blobs/`, or `node_modules/` — `.vercelignore`
already excludes them. Accounts and credits on Vercel live in Postgres and
start empty; the Muse database is a separate fallback and is not copied.

## Known gaps on the live site

- **Video generation** is wired to the Muse Video 2 API (api.meta.ai) in
  `api/actions.ts`, asynchronously: generateClip creates the Meta job
  and returns immediately, and listing My Videos checks the engine and
  completes the job with the finished MP4 (or refunds it on failure).
  It needs the `META_MODEL_API_KEY` environment variable (step 2 above)
  — without it, Generate shows a clear "not connected yet" message and
  **charges no credits**. The key has not had a live test from the build
  VM (the VM's network blocks api.meta.ai), so the first real generation
  on the live site is the first live test.
- **Improve my prompt** likewise reports it is not connected yet instead
  of faking a rewrite.
- Reference images over ~3 MB are rejected with a readable message
  (Vercel function request bodies cap at ~4.5 MB).
- The owner setup panel for the Google client ID only works in Muse;
  on Vercel use the `GOOGLE_CLIENT_ID` environment variable (the endpoint
  refuses unauthenticated changes so nobody can hijack sign-in).
