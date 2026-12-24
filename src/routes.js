import { Router } from "express";
import { fromNodeHeaders } from "better-auth/node";
import { z } from "zod";
import {
  MAGIC_LINK_COOLDOWN_MS,
  MAGIC_LINK_HOURLY_WINDOW_SECONDS,
  MAGIC_LINK_PER_EMAIL_HOURLY_LIMIT,
  MAGIC_LINK_PER_IP_EMAIL_HOURLY_LIMIT,
  MAGIC_LINK_PER_IP_HOURLY_LIMIT,
  MAGIC_LINK_TTL_MS,
  devOtpEnabled,
  verifyTurnstile,
} from "./auth.js";
import { auth, trustedOrigins } from "./bauth.js";
import { findUserByEmail } from "./db.js";
import { EmailPayloadError, decryptEmailInput } from "./email-crypto.js";
import {
  claimCooldown,
  cooldownKey,
  getJson,
  getTtlSeconds,
  hourlyEmailKey,
  hourlyIpKey,
  hourlyPairKey,
  incrementWithWindow,
  issuedKey,
  saveJson,
} from "./magic-store.js";

/**
 * Wrapper routes mounted at /api/auth/magic-link (before the Better
 * Auth handler). Better Auth owns token generation/verification, user
 * creation, sessions, and the verify redirect; this layer adds
 * Turnstile checks (on BOTH endpoints), the atomic resend cooldown,
 * composite hourly caps, and enumeration resistance. Better Auth's own
 * issuance endpoint is disabled (see bauth.js disabledPaths), so this
 * wrapper is the only way to request a link over HTTP.
 * Mounted paths: POST /request, POST /resend.
 */

const MAGIC_REDIS_TTL_SECONDS = MAGIC_LINK_TTL_MS / 1000 + 60;
const frontendOrigin = trustedOrigins[0] ?? "http://localhost:3000";

/**
 * The same validator Better Auth applies to its sign-in body
 * (`z.email()` in the magic-link plugin, zod v4). Using it here means
 * anything Better Auth would reject is refused upfront with a clean
 * 400 — never passed through to fail as a 500 downstream.
 */
const emailSchema = z.email();
function isValidEmail(value) {
  return emailSchema.safeParse(value).success;
}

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

/**
 * Shared Turnstile gate for /request AND /resend. Returns true when the
 * caller may proceed; otherwise sends the error response. (The frontend
 * must send `turnstileToken` on resend too — a prior request must not
 * become a captcha-free way to keep bombing an inbox.)
 */
async function verifyTurnstileOrReject(req, res) {
  const turnstile = await verifyTurnstile(req.body?.turnstileToken, req.ip);
  if (turnstile.notConfigured) {
    sendError(
      res,
      503,
      "SERVER_NOT_CONFIGURED",
      "Verification is not configured on the server.",
    );
    return false;
  }
  if (!turnstile.ok) {
    sendError(
      res,
      401,
      "TURNSTILE_FAILED",
      "Verification failed. Please try again.",
    );
    return false;
  }
  return true;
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
  const ip = req.ip ?? "unknown";

  // 1) Atomic cooldown claim (SET NX EX, 30s). Parallel bursts get
  // exactly one winner; everyone else is told to wait. Counting this
  // before the existence check keeps ghost logins identical to real ones.
  const claimed = await claimCooldown(email, MAGIC_LINK_COOLDOWN_MS / 1000);
  if (!claimed) {
    const retryAfterSeconds =
      (await getTtlSeconds(cooldownKey(email))) ??
      Math.ceil(MAGIC_LINK_COOLDOWN_MS / 1000);
    sendError(res, 429, "MAGIC_LINK_COOLDOWN", "Wait before requesting another link.", {
      retryAfterSeconds,
    });
    return null;
  }

  // 2) Hourly caps, all counted before the existence check (ghost logins
  // count identically) and before Better Auth is invoked — past any cap
  // the request is rejected without sending anything, until the window
  // resets. Counters are IP-aware so one client cannot burn a victim's
  // whole allowance: the tight 10/hour cap is per (IP, email) pair, with
  // a looser global per-email backstop (30/hour) and a per-IP global cap
  // (60/hour across all addresses) bounding total mail from one client.
  //
  // ORDER MATTERS: the per-(IP, email) pair cap is checked BEFORE the
  // global per-email cap. Counters increment as they are checked, so if
  // the global per-email counter went first, requests rejected by the
  // pair cap would still consume the victim's global quota — one IP
  // sending 31 requests (10 accepted) would lock the real owner (on a
  // different IP) out for the rest of the hour. With the pair first,
  // rejected attempts only ever burn the attacker's own pair/IP
  // counters. (Residual trade-off: 3+ IPs could still fill the global
  // 30 — accepted cost of bounding total mail to one address.)
  const caps = [
    { key: hourlyIpKey(ip), limit: MAGIC_LINK_PER_IP_HOURLY_LIMIT },
    { key: hourlyPairKey(ip, email), limit: MAGIC_LINK_PER_IP_EMAIL_HOURLY_LIMIT },
    { key: hourlyEmailKey(email), limit: MAGIC_LINK_PER_EMAIL_HOURLY_LIMIT },
  ];
  for (const cap of caps) {
    const count = await incrementWithWindow(cap.key, MAGIC_LINK_HOURLY_WINDOW_SECONDS);
    if (count > cap.limit) {
      const retryAfterSeconds =
        (await getTtlSeconds(cap.key)) ?? MAGIC_LINK_HOURLY_WINDOW_SECONDS;
      sendError(res, 429, "MULTIPLE_ATTEMPTS", "Multiple Attempts Error", {
        retryAfterSeconds,
        limit: cap.limit,
      });
      return null;
    }
  }

  const user = await findUserByEmail(email);
  const shouldSend = intent === "signup" || !!user;

  // Issued marker (separate from the 30s cooldown claim) — its presence
  // is what /resend checks, and it is written either way so resend
  // behavior matches for existing and unknown addresses alike.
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
    // Validator parity above should make this unreachable for email
    // shape, but map any Better Auth 400 to a clean client error rather
    // than leaking a 500 for a validation failure.
    const status = error?.status ?? error?.statusCode;
    if (status === 400) {
      sendError(res, 400, "VALIDATION_ERROR", "Enter a valid email address.");
    } else {
      sendError(res, 500, "SERVER_ERROR", "Something went wrong. Please try again.");
    }
    return null;
  }

  // The plugin stashes the generated URL for dev-mode display (and only
  // in development — see bauth.js). Guard the read the same way.
  if (!devOtpEnabled()) return "";
  const stash = await getJson(`ba:devlink:${email}`);
  return stash?.url ?? "";
}

function magicLinkIssuedResponse(res, link) {
  return res.json({
    ok: true,
    expiresInSeconds: MAGIC_LINK_TTL_MS / 1000,
    // Empty link = silently dropped request (login, unknown account):
    // production responses are byte-identical either way. The working
    // link is exposed only in explicit development with
    // ALLOW_DEV_OTP=true — never in production, staging, or when
    // NODE_ENV is unset.
    ...(devOtpEnabled() && link ? { devMagicLink: link } : {}),
  });
}

/** POST /request — Turnstile + validation, then email a sign-in link via Better Auth. */
authRouter.post("/request", async (req, res) => {
  const intent = parseIntent(req.body?.intent);

  if (!(await verifyTurnstileOrReject(req, res))) return undefined;

  const email = await decryptRequestEmail(req, res);
  if (email === undefined) return undefined;
  if (!isValidEmail(email)) {
    return sendError(res, 400, "VALIDATION_ERROR", "Enter a valid email address.");
  }

  const link = await issueMagicLink(email, intent, req, res);
  if (link === null) return undefined;
  return magicLinkIssuedResponse(res, link);
});

/**
 * POST /resend — issue a replacement link during an in-flight
 * "check your email" flow (same Turnstile gate, cooldown, and caps as
 * /request; requires a prior request). Enumeration behavior matches
 * /request. The frontend must send a fresh `turnstileToken` here too.
 */
authRouter.post("/resend", async (req, res) => {
  const intent = parseIntent(req.body?.intent);

  if (!(await verifyTurnstileOrReject(req, res))) return undefined;

  const email = await decryptRequestEmail(req, res);
  if (email === undefined) return undefined;
  if (!isValidEmail(email)) {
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
