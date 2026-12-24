/**
 * Shared auth constants + Cloudflare Turnstile verification.
 * Sessions, users, and magic-link tokens are owned by Better Auth
 * (see bauth.js); this module only holds what the wrapper routes need.
 */
export const MAGIC_LINK_TTL_MS = 15 * 60 * 1000;
export const MAGIC_LINK_COOLDOWN_MS = 30 * 1000;
/** Max magic-link emails issued per email address per rolling hour. */
export const MAGIC_LINK_HOURLY_LIMIT = 10;
export const MAGIC_LINK_HOURLY_WINDOW_SECONDS = 60 * 60;

const isProduction = process.env.NODE_ENV === "production";

/**
 * Server-side Cloudflare Turnstile verification.
 * - The frontend's local-dev placeholder token is accepted outside
 *   production (the widget cannot run without a site key).
 * - Without a configured secret, verification is skipped outside
 *   production and refused in production.
 */
export async function verifyTurnstile(token, remoteIp) {
  const secret = process.env.TURNSTILE_SECRET_KEY ?? "";

  if (!token || token === "dev-placeholder-token") {
    if (!isProduction) {
      console.warn("[turnstile] skipped (dev placeholder token)");
      return { ok: true };
    }
    return { ok: false };
  }

  if (!secret) {
    if (isProduction) {
      console.error("[turnstile] TURNSTILE_SECRET_KEY is not configured");
      return { ok: false, notConfigured: true };
    }
    console.warn("[turnstile] skipped (no TURNSTILE_SECRET_KEY set)");
    return { ok: true };
  }

  try {
    const body = new URLSearchParams({ secret, response: token });
    if (remoteIp) body.set("remoteip", remoteIp);
    const res = await fetch(
      "https://challenges.cloudflare.com/turnstile/v0/siteverify",
      {
        method: "POST",
        body,
        signal: AbortSignal.timeout(5000),
      },
    );
    const data = await res.json();
    return { ok: data.success === true };
  } catch (error) {
    console.error("[turnstile] siteverify request failed:", error.message);
    return { ok: false };
  }
}
