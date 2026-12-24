import { Router } from "express";
import { fromNodeHeaders } from "better-auth/node";
import {
  MAGIC_LINK_COOLDOWN_MS,
  MAGIC_LINK_HOURLY_LIMIT,
  MAGIC_LINK_HOURLY_WINDOW_SECONDS,
  MAGIC_LINK_TTL_MS,
  verifyTurnstile,
} from "./auth.js";
import { auth, trustedOrigins } from "./bauth.js";
import { findUserByEmail } from "./db.js";
import { EmailPayloadError, decryptEmailInput } from "./email-crypto.js";
import {
  getJson,
  getTtlSeconds,
  hourlyKey,
  incrementWithWindow,
  issuedKey,
  saveJson,
} from "./magic-store.js";

/**
 * Wrapper routes mounted at /api/auth/magic-link (before the Better
 * Auth handler). Better Auth owns token generation/verification, user
 * creation, sessions, and the verify redirect; this layer adds
 * Turnstile checks, the resend cooldown, and enumeration resistance.
 * Mounted paths: POST /request, POST /resend.
 */

const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const MAGIC_REDIS_TTL_SECONDS = MAGIC_LINK_TTL_MS / 1000 + 60;
const frontendOrigin = trustedOrigins[0] ?? "http://localhost:3000";

function sendError(res, status, code, message, extra = {}) {
  return res.status(status).json({ error: { code, message, ...extra } });
}

function normalizeEmail(value) {
  return typeof value === "string" ? value.trim().toLowerCase() : "";
}

function parseIntent(value) {
  return value === "login" ? "login" : "signup";
}

/** Decrypts the submitted email (JWE from the browser, plaintext otherwise). Sends the error response on failure. */
async function decryptRequestEmail(req, res) {
  try {
    return normalizeEmail(await decryptEmailInput(req.body?.email));
  } catch (error) {
    if (error instanceof EmailPayloadError) {
      sendError(res, error.status, error.code, error.message);
      return undefined;
    }
    throw error;
  }
}

function devLinkAllowed() {
  return (
    process.env.NODE_ENV !== "production" &&
    process.env.ALLOW_DEV_OTP !== "false"
  );
}

export const authRouter = Router();

/**
 * Enumeration resistance: the response is identical whether or not the
 * account exists. For login intents, unknown emails still get the same
 * success response and cooldown marker — but Better Auth is never
 * invoked, so no email is sent and no token is created. The existence
 * decision stays server-side only. (Signup always sends: new accounts
 * are created on click, existing accounts sign in.)
 *
 * Returns the dev link (real send, dev mode), "" (silent drop or no
 * dev link), or null after sending an error response.
 */
async function issueMagicLink(email, intent, req, res) {
  const now = Date.now();
  const issued = await getJson(issuedKey(email));
  if (issued && now - issued.createdAt < MAGIC_LINK_COOLDOWN_MS) {
    const retryAfterSeconds = Math.ceil(
      (MAGIC_LINK_COOLDOWN_MS - (now - issued.createdAt)) / 1000,
    );
    sendError(res, 429, "MAGIC_LINK_COOLDOWN", "Wait before requesting another link.", {
      retryAfterSeconds,
    });
    return null;
  }

  // Hourly cap: max MAGIC_LINK_HOURLY_LIMIT link emails per email per
  // rolling hour. Counted before the existence check (ghost logins
  // count identically) and before Better Auth is invoked — past the
  // cap the request is rejected without sending anything, until the
  // window resets.
  const hourlyCount = await incrementWithWindow(
    hourlyKey(email),
    MAGIC_LINK_HOURLY_WINDOW_SECONDS,
  );
  if (hourlyCount > MAGIC_LINK_HOURLY_LIMIT) {
    const retryAfterSeconds =
      (await getTtlSeconds(hourlyKey(email))) ??
      MAGIC_LINK_HOURLY_WINDOW_SECONDS;
    sendError(res, 429, "MULTIPLE_ATTEMPTS", "Multiple Attempts Error", {
      retryAfterSeconds,
      limit: MAGIC_LINK_HOURLY_LIMIT,
    });
    return null;
  }

  const user = await findUserByEmail(email);
  const shouldSend = intent === "signup" || !!user;

  // Cooldown marker is written either way, so resend behavior matches.
  await saveJson(issuedKey(email), { createdAt: now }, MAGIC_REDIS_TTL_SECONDS);
  if (!shouldSend) return "";

  const callbackURL =
    intent === "signup" && !user ? `${frontendOrigin}/?signed_up=1` : frontendOrigin;
  try {
    await auth.api.signInMagicLink({
      body: {
        email,
        callbackURL,
        errorCallbackURL: frontendOrigin,
        metadata: { intent },
      },
      headers: fromNodeHeaders(req.headers),
    });
  } catch (error) {
    console.error("[bauth] signInMagicLink failed:", error?.message ?? error);
    sendError(res, 500, "SERVER_ERROR", "Something went wrong. Please try again.");
    return null;
  }

  // The plugin stashed the generated URL for dev-mode display.
  const stash = await getJson(`ba:devlink:${email}`);
  return stash?.url ?? "";
}

function magicLinkIssuedResponse(res, link) {
  return res.json({
    ok: true,
    expiresInSeconds: MAGIC_LINK_TTL_MS / 1000,
    // Empty link = silently dropped request (login, unknown account):
    // production responses are byte-identical either way.
    ...(devLinkAllowed() && link ? { devMagicLink: link } : {}),
  });
}

/** POST /request — validate + Turnstile, then email a sign-in link via Better Auth. */
authRouter.post("/request", async (req, res) => {
  const turnstileToken = req.body?.turnstileToken;
  const intent = parseIntent(req.body?.intent);

  const turnstile = await verifyTurnstile(turnstileToken, req.ip);
  if (turnstile.notConfigured) {
    return sendError(
      res,
      503,
      "SERVER_NOT_CONFIGURED",
      "Verification is not configured on the server.",
    );
  }
  if (!turnstile.ok) {
    return sendError(
      res,
      401,
      "TURNSTILE_FAILED",
      "Verification failed. Please try again.",
    );
  }

  const email = await decryptRequestEmail(req, res);
  if (email === undefined) return undefined;
  if (!EMAIL_PATTERN.test(email)) {
    return sendError(res, 400, "VALIDATION_ERROR", "Enter a valid email address.");
  }

  const link = await issueMagicLink(email, intent, req, res);
  if (link === null) return undefined;
  return magicLinkIssuedResponse(res, link);
});

/**
 * POST /resend — issue a replacement link during an in-flight
 * "check your email" flow (same per-email cooldown; requires a prior
 * request). Enumeration behavior matches /request.
 */
authRouter.post("/resend", async (req, res) => {
  const intent = parseIntent(req.body?.intent);

  const email = await decryptRequestEmail(req, res);
  if (email === undefined) return undefined;
  if (!EMAIL_PATTERN.test(email)) {
    return sendError(res, 400, "VALIDATION_ERROR", "Enter a valid email address.");
  }
  if (!(await getJson(issuedKey(email)))) {
    return sendError(
      res,
      400,
      "MAGIC_LINK_NOT_FOUND",
      "No sign-in link was requested for this email. Request a new one.",
    );
  }

  const link = await issueMagicLink(email, intent, req, res);
  if (link === null) return undefined;
  return magicLinkIssuedResponse(res, link);
});
