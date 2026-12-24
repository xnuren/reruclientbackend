import { betterAuth } from "better-auth";
import { magicLink } from "better-auth/plugins";
import { Kysely, PostgresDialect } from "kysely";
import { pool } from "./db.js";
import { devOtpEnabled, isDevelopment } from "./auth.js";
import { sendMagicLinkEmail } from "./mailer.js";
import { saveJson } from "./magic-store.js";

/**
 * Better Auth instance (magic-link only). Owns users, sessions, and
 * verification tokens in Postgres (tables created by initDb()).
 *
 * Our Express wrapper (routes.js) sits in front for Turnstile checks,
 * the resend cooldown, and enumeration resistance; it then delegates
 * to `auth.api.signInMagicLink`, whose verify endpoint consumes the
 * token, sets the session cookie, and redirects to callbackURL.
 *
 * SECURITY: the plugin's own POST /sign-in/magic-link HTTP endpoint is
 * disabled below (disabledPaths) — left enabled, anyone could call it
 * directly and skip every wrapper check (Turnstile, cooldown, hourly
 * caps, enumeration guard). Issuing links server-side via the auth API
 * (what routes.js does) is unaffected; the verify endpoint stays live.
 */

const secret = process.env.BETTER_AUTH_SECRET ?? "";
if (!secret && !isDevelopment) {
  // Fail closed everywhere except explicit local development: a known
  // fallback secret (or none) must never sign sessions on a real deploy,
  // including when NODE_ENV is unset or mistyped.
  console.error(
    "[bauth] BETTER_AUTH_SECRET is required unless NODE_ENV=development",
  );
  process.exit(1);
}
if (!secret) {
  console.warn("[bauth] BETTER_AUTH_SECRET not set — using insecure dev fallback (development only)");
}

export const trustedOrigins = (
  process.env.FRONTEND_ORIGIN ?? "http://localhost:3000"
)
  .split(",")
  .map((origin) => origin.trim())
  .filter(Boolean);

export const authBaseURL = (
  process.env.BETTER_AUTH_URL ??
  process.env.MAGIC_LINK_BASE_URL ??
  `http://localhost:${process.env.PORT ?? 4000}`
).replace(/\/$/, "");

const cookieDomain = process.env.COOKIE_DOMAIN || undefined;

export const kyselyDb = new Kysely({
  dialect: new PostgresDialect({ pool }),
});

export const auth = betterAuth({
  secret: secret || "dev-only-insecure-secret-change-me-0123456789",
  baseURL: authBaseURL,
  trustedOrigins,
  // Block the plugin's direct HTTP issuance endpoint (see header note).
  // Normalized path, base URL stripped — matches POST /api/auth/sign-in/magic-link.
  disabledPaths: ["/sign-in/magic-link"],
  database: { type: "postgres", db: kyselyDb },
  emailAndPassword: { enabled: false },
  session: {
    expiresIn: 60 * 60 * 24 * 30, // 30 days
    updateAge: 60 * 60 * 24, // refresh session expiry daily
  },
  advanced: cookieDomain
    ? { crossSubDomainCookies: { enabled: true, domain: cookieDomain } }
    : undefined,
  plugins: [
    magicLink({
      expiresIn: 15 * 60, // 15 minutes
      storeToken: "hashed",
      sendMagicLink: async ({ email, url, metadata }) => {
        const intent = metadata?.intent === "login" ? "login" : "signup";
        // Dev only: stash the raw link briefly so the wrapper route can
        // expose it as devMagicLink for local demos. In every other mode
        // the raw link is NEVER persisted — that would undo hashed token
        // storage (anyone with Redis read access could sign in as anyone).
        if (devOtpEnabled()) {
          await saveJson(`ba:devlink:${email}`, { url }, 120).catch(() => {});
        }
        // Fire-and-forget on purpose: awaiting a (possibly slow) SMTP send
        // makes response time reveal whether the account exists — real
        // sends take seconds, silently-dropped ghost logins return
        // instantly. Errors are logged only, never surfaced to the caller.
        sendMagicLinkEmail(email, url, intent).catch((error) => {
          console.error("[mailer] failed to send magic link:", error.message);
        });
      },
    }),
  ],
});
