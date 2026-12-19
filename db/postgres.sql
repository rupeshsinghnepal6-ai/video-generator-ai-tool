-- Postgres schema for the Vercel deployment (DATABASE_URL).
--
-- You normally do NOT need to run this by hand: api/_db.ts creates these
-- tables automatically on first use (CREATE TABLE IF NOT EXISTS) when the
-- Serverless Function first connects. This file is the same DDL for
-- inspecting the schema or pre-creating it in Neon/Supabase SQL editors.
-- Keep it in sync with POSTGRES_DDL in api/_db.ts.
--
-- It mirrors the Muse SQLite schema (server/src/schema.ts), plus
-- job_media for preview/reference image bytes (no ctx.blobs on Vercel).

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
