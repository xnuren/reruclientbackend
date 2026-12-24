/**
 * Shared auth constants + Cloudflare Turnstile verification.
 * Sessions, users, and magic-link tokens are owned by Better Auth
 * (see bauth.js); this module only holds what the wrapper routes need.
 */
export const MAGIC_LINK_TTL_MS = 15 * 60 * 1000;
export const MAGIC_LINK_COOLDOWN_MS = 30 * 1000;

/** Rolling-hour issuance caps (fixed windows, see routes.js issueMagicLink). */
export const MAGIC_LINK_HOURLY_WINDOW_SECONDS = 60 * 60;
/**
 * Per (IP, email) pair: one client may request at most this many links
 * for one address per hour.
 */
export const MAGIC_LINK_PER_IP_EMAIL_HOURLY_LIMIT = 10;
/**
 * Per email globally (all IPs): a higher backstop so a single attacker
 * cannot exhaust a victim's pair quota from many IPs and lock them out,
 * while still bounding total mail to any one address.
 */
export const MAGIC_LINK_PER_EMAIL_HOURLY_LIMIT = 30;
/**
 * Per IP globally (all addresses): one client hammering many different
 * addresses is capped too, bounding total mail sent from a single IP.
 */
export const MAGIC_LINK_PER_IP_HOURLY_LIMIT = 60;

/**
 * True only in explicit local development. Every dev-only shortcut
 * (Turnstile skip, devMagicLink exposure, link logging) is gated on the
 * exact string "development" — an unset or mistyped NODE_ENV on a real
 * deployment must fail closed, never open.
 */
export const isDevelopment = process.env.NODE_ENV === "development";

/**
 * Whether working sign-in links may be exposed in API responses / Redis
 * for local demos. Requires BOTH NODE_ENV=development AND
 * ALLOW_DEV_OTP=true — anything else (production, staging, unset) is off.
 */
export function devOtpEnabled() {
  return isDevelopment && process.env.ALLOW_DEV_OTP === "true";
}

/**
 * Server-side Cloudflare Turnstile verification.
 * - The frontend's local-dev placeholder token is accepted ONLY in
 *   development (the widget cannot run there without a site key).
 * - Without a configured secret, verification is skipped ONLY in
 *   development and refused with `notConfigured` everywhere else —
 *   including production, staging, and an unset NODE_ENV.
 */
export async function verifyTurnstile(token, remoteIp) {
  const secret = process.env.TURNSTILE_SECRET_KEY ?? "";

  if (!token || token === "dev-placeholder-token") {
    if (isDevelopment) {
      console.warn("[turnstile] skipped (dev placeholder token, development only)");
      return { ok: true };
    }
    return { ok: false };
  }

  if (!secret) {
    if (isDevelopment) {
      console.warn("[turnstile] skipped (no TURNSTILE_SECRET_KEY set, development only)");
      return { ok: true };
    }
    console.error("[turnstile] TURNSTILE_SECRET_KEY is not configured");
    return { ok: false, notConfigured: true };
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
