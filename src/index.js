import "./env.js";

import cors from "cors";
import express from "express";
import { closeDb, initDb, pingDb } from "./db.js";
import { toNodeHandler } from "better-auth/node";
import { auth, kyselyDb } from "./bauth.js";
import { readEncryptionCert } from "./email-crypto.js";
import { closeRedis, pingRedis } from "./magic-store.js";
import { authRouter } from "./routes.js";

const app = express();
const port = Number(process.env.PORT ?? 4000);

// Per-IP rate limits and Turnstile's remoteip both rely on req.ip. By
// default Express does NOT trust X-Forwarded-For (req.ip is the direct
// peer) — correct when this server is exposed directly, since clients
// could otherwise spoof XFF to mint fresh IPs. Behind a trusted proxy
// (one that strips/sets XFF itself), set TRUST_PROXY to the hop count
// (e.g. TRUST_PROXY=1) or a proxy address so req.ip is the real client.
const trustProxy = process.env.TRUST_PROXY?.trim();
if (trustProxy) {
  if (/^\d+$/.test(trustProxy)) {
    app.set("trust proxy", Number(trustProxy));
  } else if (trustProxy === "true" || trustProxy === "false") {
    app.set("trust proxy", trustProxy === "true");
  } else {
    app.set(
      "trust proxy",
      trustProxy
        .split(",")
        .map((part) => part.trim())
        .filter(Boolean),
    );
  }
}

if (process.env.NODE_ENV === "development") {
  console.warn(
    "[server] NODE_ENV=development — Turnstile bypass and devMagicLink are ENABLED. Never deploy like this.",
  );
}
const allowedOrigins = (process.env.FRONTEND_ORIGIN ?? "http://localhost:3000")
  .split(",")
  .map((origin) => origin.trim())
  .filter(Boolean);

app.use(
  cors({
    origin(origin, callback) {
      // Allow non-browser requests (no Origin) and configured origins.
      if (!origin || allowedOrigins.includes(origin)) {
        callback(null, true);
      } else {
        callback(new Error(`Origin ${origin} is not allowed`));
      }
    },
    credentials: true,
  }),
);
// Wrapper routes first (scoped JSON parser), then the Better Auth
// handler for everything else under /api/auth — mounted before the
// global JSON parser so BA can read request bodies itself.
app.use("/api/auth/magic-link", express.json({ limit: "16kb" }), authRouter);
// Public cert for Adyen-style client-side email encryption (JWE).
app.get("/api/auth/encryption-cert", (_req, res) => {
  try {
    res
      .type("application/x-x509-ca-cert")
      .set("Cache-Control", "public, max-age=3600")
      .send(readEncryptionCert());
  } catch (error) {
    console.error("[email-crypto] encryption cert unavailable:", error.message);
    res.status(500).json({
      error: { code: "CERT_UNAVAILABLE", message: "Encryption certificate unavailable" },
    });
  }
});
app.all("/api/auth/*splat", toNodeHandler(auth));
app.use(express.json({ limit: "16kb" }));

app.get("/health", async (_req, res) => {
  const checks = { postgres: "error", redis: "error" };
  try {
    await pingDb();
    checks.postgres = "ok";
  } catch {}
  try {
    await pingRedis();
    checks.redis = "ok";
  } catch {}
  const healthy = checks.postgres === "ok" && checks.redis === "ok";
  res.status(healthy ? 200 : 503).json({
    ok: healthy,
    service: "reru-auth",
    checks,
  });
});

app.use((_req, res) => {
  res.status(404).json({ error: { code: "NOT_FOUND", message: "Not found." } });
});

// eslint-disable-next-line no-unused-vars
app.use((error, _req, res, _next) => {
  console.error("[server] unhandled error:", error);
  res
    .status(500)
    .json({ error: { code: "SERVER_ERROR", message: "Something went wrong." } });
});

// Fail fast with a clear message if Postgres/Redis are not up yet.
try {
  await initDb();
  await pingRedis();
} catch (error) {
  console.error(
    `[server] cannot reach Postgres/Redis (${error.message}). ` +
      "Start them with `npm run db:up` in server/, then retry.",
  );
  await closeDb().catch(() => {});
  closeRedis();
  process.exit(1);
}

const server = app.listen(port, () => {
  console.log(`[server] reru-auth listening on http://localhost:${port}`);
});

async function shutdown(signal) {
  console.log(`[server] ${signal} received, shutting down...`);
  server.close(async () => {
    await kyselyDb.destroy().catch(() => {});
    await closeDb().catch(() => {});
    closeRedis();
    process.exit(0);
  });
  setTimeout(() => process.exit(1), 10000).unref();
}
process.on("SIGTERM", () => shutdown("SIGTERM"));
process.on("SIGINT", () => shutdown("SIGINT"));
