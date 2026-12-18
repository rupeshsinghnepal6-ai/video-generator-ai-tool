// Serves preview/reference image bytes stored in Postgres (job_media).
//
// In Muse these images live in ctx.blobs and the client gets a blob URL.
// On Vercel there is no blob store wired up, so api/actions.ts stores the
// bytes in Postgres under an unguessable key and hands the client
// /api/media?key=... — a capability URL with the same trust model as a
// blob URL: whoever holds the link can view that one image, and keys are
// two random UUIDs, so they cannot be guessed or enumerated.

import { query } from "./_db";

type MediaRow = { content_type: string; data: Buffer };

export async function GET(request: Request): Promise<Response> {
  const key = new URL(request.url).searchParams.get("key") ?? "";
  if (!key || key.length > 200) {
    return new Response("Not found", { status: 404 });
  }
  let rows: MediaRow[];
  try {
    rows = await query<MediaRow>(
      "SELECT content_type, data FROM job_media WHERE key = $1 LIMIT 1",
      [key],
    );
  } catch (e) {
    console.error("media lookup error", e);
    return new Response("Media unavailable", { status: 500 });
  }
  const row = rows[0];
  if (!row) return new Response("Not found", { status: 404 });
  return new Response(new Uint8Array(row.data), {
    status: 200,
    headers: {
      "content-type": row.content_type,
      "content-length": String(row.data.length),
      // Capability URL for one user's image: cache privately, never let
      // the bytes be sniffed or executed as a document.
      "cache-control": "private, max-age=86400",
      "x-content-type-options": "nosniff",
      "content-security-policy": "sandbox",
    },
  });
}
