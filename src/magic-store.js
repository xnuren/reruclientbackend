import Redis from "ioredis";
import { Redis as UpstashRedis } from "@upstash/redis";

/**
 * Redis store for magic-link auth, over either transport:
 *  1. Upstash REST — UPSTASH_REDIS_REST_URL + UPSTASH_REDIS_REST_TOKEN
 *     (divided URL/token pair). Takes precedence when both are set.
 *  2. Local TCP Redis — REDIS_URL (default redis://localhost:6379).
 *
 * Keys:
 *  - magic:issued:<email>   -> { createdAt }  (resend cooldown / existence)
 *  - magic:hourly:<email>   -> counter        (10/hour issuance cap, 1h window)
 *  - ba:devlink:<email>     -> { url }        (dev-mode link stash, 2 min)
 * Magic-link tokens themselves live in Postgres (Better Auth).
 */
const upstashUrl = process.env.UPSTASH_REDIS_REST_URL;
const upstashToken = process.env.UPSTASH_REDIS_REST_TOKEN;

let backend;
if (upstashUrl && upstashToken) {
  const client = new UpstashRedis({ url: upstashUrl, token: upstashToken });
  backend = {
    name: "upstash-rest",
    get: (key) => client.get(key),
    setEx: (key, value, ttlSeconds) => client.set(key, value, { ex: ttlSeconds }),
    setNxEx: (key, ttlSeconds) => client.set(key, "1", { nx: true, ex: ttlSeconds }),
    incr: (key) => client.incr(key),
    expire: (key, ttlSeconds) => client.expire(key, ttlSeconds),
    ttl: (key) => client.ttl(key),
    del: (key) => client.del(key),
    ping: () => client.ping(),
    close: () => {},
  };
} else {
  const client = new Redis(process.env.REDIS_URL ?? "redis://localhost:6379", {
    maxRetriesPerRequest: 3,
  });
  client.on("error", (error) => {
    console.error("[redis] connection error:", error.message);
  });
  backend = {
    name: "tcp",
    get: (key) => client.get(key),
    setEx: (key, value, ttlSeconds) => client.set(key, value, "EX", ttlSeconds),
    setNxEx: (key, ttlSeconds) => client.set(key, "1", "NX", "EX", ttlSeconds),
    incr: (key) => client.incr(key),
    expire: (key, ttlSeconds) => client.expire(key, ttlSeconds),
    ttl: (key) => client.ttl(key),
    del: (key) => client.del(key),
    ping: () => client.ping(),
    close: () => client.disconnect(),
  };
}

console.log(`[magic-store] using ${backend.name} transport`);

export const issuedKey = (email) => `magic:issued:${email}`;
export const hourlyKey = (email) => `magic:hourly:${email}`;

/**
 * Atomically increments a fixed-window counter; the window TTL starts
 * on the first increment. Returns the new count for this window.
 */
export async function incrementWithWindow(key, windowSeconds) {
  const count = await backend.incr(key);
  if (count === 1) await backend.expire(key, windowSeconds);
  return count;
}

/** Seconds left in the key's TTL, or null when missing / no expiry. */
export async function getTtlSeconds(key) {
  const ttl = await backend.ttl(key);
  return typeof ttl === "number" && ttl > 0 ? ttl : null;
}

export async function saveJson(key, record, ttlSeconds) {
  await backend.setEx(key, JSON.stringify(record), ttlSeconds);
}

/** Returns the parsed record, or null. Handles transports that auto-parse JSON. */
export async function getJson(key) {
  const raw = await backend.get(key);
  if (raw == null) return null;
  if (typeof raw !== "string") return raw;
  try {
    return JSON.parse(raw);
  } catch {
    return null;
  }
}

export async function deleteKey(key) {
  await backend.del(key);
}

/**
 * Atomically records a JWE token id for replay detection
 * (SET NX EX freshness window + 60s cushion). True when the id was
 * already recorded (replay). Mirrors the goapi validator.
 */
export async function recordJti(jti) {
  const result = await backend.setNxEx(`jwe:jti:${jti}`, 360);
  return result === null;
}

export async function pingRedis() {
  await backend.ping();
}

export async function closeRedis() {
  backend.close();
}
