// Copy of server/src/shared.ts, kept inside api/ so Vercel bundles it
// with the Serverless Function. Vercel does not bundle modules imported
// from outside api/ (../server/src/shared), so importing that path
// breaks the deployed function at runtime (ERR_MODULE_NOT_FOUND).
//
// Keep this file in sync with server/src/shared.ts: the two runtimes
// must never drift on credit pricing or Google sign-in. Any change to
// the shared helpers must be made in both files.

// Shared logic for both runtimes of this site:
//
// - In Muse, `server/src/actions.ts` runs these helpers against the
//   artifact's built-in database (ctx.db, SQLite) — that remains the
//   fallback and keeps working exactly as before.
// - On Vercel, `api/actions.ts` (a Serverless Function) imports this same
//   module and runs it against Postgres via the DATABASE_URL environment
//   variable.
//
// Keep this file free of Muse SDK and database imports: only web-standard
// APIs (fetch, crypto.subtle, atob, TextEncoder) so it runs unchanged in
// both places. Credit pricing and Google sign-in verification live here so
// the two runtimes can never drift apart on money or auth.

// Credit pricing, from the Muse Video 2 API cost discussed with the owner:
// $0.08 per second of video, 1 credit = $0.01, so 8 credits per second.
// Every new account gets exactly 1,000 free credits, once per Google
// account. Sign-in is Google only — no email/password form, no
// verification code — because a Google account is already verified by
// Google, which is also what stops one person farming free credits with
// throwaway addresses.
export const CREDITS_PER_SECOND = 8;
export const FREE_CREDITS = 1000;

export const GOOGLE_CLIENT_ID_RE = /^[A-Za-z0-9_-]+\.apps\.googleusercontent\.com$/;
const GOOGLE_ISSUERS = new Set(["accounts.google.com", "https://accounts.google.com"]);

export async function hashSecret(salt: string, secret: string): Promise<string> {
  const data = new TextEncoder().encode(`${salt}:${secret}`);
  const digest = await crypto.subtle.digest("SHA-256", data);
  return Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, "0")).join("");
}

export function orientationFor(aspect: string): "landscape" | "portrait" | "square" {
  if (aspect === "9:16") return "portrait";
  if (aspect === "1:1") return "square";
  return "landscape";
}

export function nameFromEmail(email: string): string {
  const local = email.split("@")[0] ?? "";
  const cleaned = local.replace(/[._+-]+/g, " ").trim().slice(0, 80);
  return cleaned || "Creator";
}

export type GoogleProfile = { sub: string; email: string; name: string; pictureUrl: string | null };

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
export async function verifyGoogleIdToken(credential: string, clientId: string): Promise<GoogleProfile> {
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
