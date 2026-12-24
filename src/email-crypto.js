import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { compactDecrypt, importPKCS8 } from "jose";
import { recordJti } from "./magic-store.js";

/**
 * Adyen-style client-side email encryption, mirrored from the main
 * reru frontend + goapi validator: the browser JWE-encrypts
 * `{ email, generationtime, jti }` (RSA-OAEP-256 / A256GCM) to the
 * public cert embedded in the frontend (static keypair — matching
 * private key below), so no cert request precedes auth and the
 * plaintext address never travels in the request body. This module
 * decrypts with the private key (server/secure/, never committed),
 * enforces the ±5-minute freshness window, and rejects replays via
 * Redis JTI recording. Non-JWE values (curl/tests) pass through as
 * plaintext, exactly like the validator.
 */

const serverRoot = join(dirname(fileURLToPath(import.meta.url)), "..");
export const certPath =
  process.env.EMAIL_ENCRYPTION_CERT_PATH ??
  join(serverRoot, "secure", "validator-encryption.crt");
const keyPath =
  process.env.EMAIL_ENCRYPTION_KEY_PATH ??
  join(serverRoot, "secure", "validator-encryption.key");

const FRESHNESS_MS = 5 * 60 * 1000;

export class EmailPayloadError extends Error {
  constructor(code, message, status = 400) {
    super(message);
    this.name = "EmailPayloadError";
    this.code = code;
    this.status = status;
  }
}

let keyPromise = null;
function loadPrivateKey() {
  keyPromise ??= (async () => {
    const pem = readFileSync(keyPath, "utf8");
    return importPKCS8(pem, "RSA-OAEP-256");
  })().catch((error) => {
    keyPromise = null;
    throw error;
  });
  return keyPromise;
}

/** Public cert PEM (served at GET /api/auth/encryption-cert; the frontend embeds the same cert directly). */
export function readEncryptionCert() {
  const pem = readFileSync(certPath, "utf8");
  if (!pem.includes("-----BEGIN CERTIFICATE-----")) {
    throw new Error(`Encryption cert is not a PEM certificate (${certPath})`);
  }
  return pem;
}

/** JWE compact tokens have 5 segments and never contain "@". */
export function isJweCompact(value) {
  return (
    typeof value === "string" &&
    !value.includes("@") &&
    value.split(".").length === 5
  );
}

/**
 * Resolves the submitted email value: decrypts JWE payloads (with
 * freshness + replay checks), passes plaintext through unchanged.
 */
export async function decryptEmailInput(value) {
  if (!isJweCompact(value)) return value;

  let key;
  try {
    key = await loadPrivateKey();
  } catch {
    throw new EmailPayloadError(
      "EMAIL_ENCRYPTION_NOT_CONFIGURED",
      "Encrypted email payload received but decryption is not configured",
      500,
    );
  }

  let payload;
  try {
    const { plaintext } = await compactDecrypt(value, key, {
      keyManagementAlgorithms: ["RSA-OAEP-256"],
      contentEncryptionAlgorithms: ["A256GCM"],
    });
    payload = JSON.parse(new TextDecoder().decode(plaintext));
  } catch {
    throw new EmailPayloadError(
      "EMAIL_ENCRYPTION_FAILED",
      "Invalid encrypted email payload.",
    );
  }

  if (!payload || typeof payload.email !== "string" || !payload.email) {
    throw new EmailPayloadError(
      "EMAIL_ENCRYPTION_FAILED",
      "Invalid encrypted email payload.",
    );
  }

  const generationTime = Date.parse(payload.generationtime ?? "");
  if (
    Number.isNaN(generationTime) ||
    Math.abs(Date.now() - generationTime) > FRESHNESS_MS
  ) {
    throw new EmailPayloadError(
      "EMAIL_PAYLOAD_EXPIRED",
      "Encrypted email payload expired. Please try again.",
    );
  }

  if (typeof payload.jti === "string" && payload.jti) {
    let replayed = false;
    try {
      replayed = await recordJti(payload.jti);
    } catch (error) {
      // Fail open like the validator: replay check must not take auth down.
      console.error("[email-crypto] JWE replay check failed (allowing):", error.message);
    }
    if (replayed) {
      throw new EmailPayloadError(
        "EMAIL_ENCRYPTION_FAILED",
        "Invalid encrypted email payload.",
      );
    }
  }

  return payload.email;
}
