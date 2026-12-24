import { betterAuth } from "better-auth";
import { magicLink } from "better-auth/plugins";
import { Kysely, PostgresDialect } from "kysely";
import { pool } from "./db.js";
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
 */

const isProduction = process.env.NODE_ENV === "production";
const secret = process.env.BETTER_AUTH_SECRET ?? "";
if (!secret && isProduction) {
  console.error("[bauth] BETTER_AUTH_SECRET is required in production");
  process.exit(1);
}
if (!secret) {
  console.warn("[bauth] BETTER_AUTH_SECRET not set — using insecure dev fallback");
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
        // Stash the generated link briefly so the wrapper route can
        // expose it as devMagicLink in dev mode (demo display).
        await saveJson(`ba:devlink:${email}`, { url }, 120).catch(() => {});
        const intent = metadata?.intent === "login" ? "login" : "signup";
        try {
          await sendMagicLinkEmail(email, url, intent);
        } catch (error) {
          // Log only — never fail the request (avoids error/timing
          // differences that could leak account existence).
          console.error("[mailer] failed to send magic link:", error.message);
        }
      },
    }),
  ],
});
