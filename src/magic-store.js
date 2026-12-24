import Redis from "ioredis";
import { Redis as UpstashRedis } from "@upstash/redis";

/**
 * Redis store for magic-link auth, over either transport:
 *  1. Upstash REST — UPSTASH_REDIS_REST_URL + UPSTASH_REDIS_REST_TOKEN
 *     (divided URL/token pair). Takes precedence when both are set.
 *  2. Local TCP Redis — REDIS_URL (default redis://localhost:6379).
 *
 * Keys:
 *  - magic:issued:<email>          -> { createdAt }  (a link was issued; gates /resend)
 *  - magic:cooldown:<email>        -> { createdAt }  (30s atomic claim, SET NX EX)
 *  - magic:hourly:<ip>:<email>     -> counter        (10/hour per IP+email pair)
 *  - magic:hourly-email:<email>    -> counter        (30/hour per email, global backstop)
 *  - magic:hourly-ip:<ip>          -> counter        (60/hour per IP, all addresses)
 *  - ba:devlink:<email>            -> { url }        (dev-mode link stash, 2 min; development only)
 * Magic-link tokens themselves live in Postgres (Better Auth), hashed.
 */
const upstashUrl = process.env.UPSTASH_REDIS_REST_URL;
const upstashToken = process.env.UPSTASH_REDIS_REST_TOKEN;

/**
 * Atomic fixed-window increment: INCR, and start the window TTL only on
 * the first increment. A single Lua script means the counter can never
 * be left without an expiry if the second call fails (which would block
 * that key forever).
 */
const INCR_WINDOW_LUA = `
local count = redis.call('INCR', KEYS[1])
if count == 1 then
  redis.call('EXPIRE', KEYS[1], ARGV[1])
end
return count
`;

let backend;
if (upstashUrl && upstashToken) {
  const client = new UpstashRedis({ url: upstashUrl, token: upstashToken });
  backend = {
    name: "upstash-rest",
    get: (key) => client.get(key),
    setEx: (key, value, ttlSeconds) => client.set(key, value, { ex: ttlSeconds }),
    setNxEx: (key, ttlSeconds, value = "1") =>
      client.set(key, value, { nx: true, ex: ttlSeconds }),
    incr: (key) => client.incr(key),
    expire: (key, ttlSeconds) => client.expire(key, ttlSeconds),
    evalIncr: async (key, ttlSeconds) =>
      Number(await client.eval(INCR_WINDOW_LUA, [key], [String(ttlSeconds)])),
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
    setNxEx: (key, ttlSeconds, value = "1") =>
      client.set(key, value, "NX", "EX", ttlSeconds),
    incr: (key) => client.incr(key),
    expire: (key, ttlSeconds) => client.expire(key, ttlSeconds),
    evalIncr: async (key, ttlSeconds) =>
      Number(await client.eval(INCR_WINDOW_LUA, 1, key, ttlSeconds)),
    ttl: (key) => client.ttl(key),
    del: (key) => client.del(key),
    ping: () => client.ping(),
    close: () => client.disconnect(),
  };
}

console.log(`[magic-store] using ${backend.name} transport`);

export const issuedKey = (email) => `magic:issued:${email}`;
export const cooldownKey = (email) => `magic:cooldown:${email}`;
export const hourlyPairKey = (ip, email) => `magic:hourly:${ip}:${email}`;
export const hourlyEmailKey = (email) => `magic:hourly-email:${email}`;
export const hourlyIpKey = (ip) => `magic:hourly-ip:${ip}`;

/**
 * Atomically increments a fixed-window counter; the window TTL starts
 * on the first increment. Returns the new count for this window.
 * Lua-first (atomic); falls back to best-effort INCR + EXPIRE only if
 * script execution is unavailable on the transport.
 */
export async function incrementWithWindow(key, windowSeconds) {
  try {
    return await backend.evalIncr(key, windowSeconds);
  } catch {
    const count = await backend.incr(key);
    if (count === 1) await backend.expire(key, windowSeconds);
    return count;
  }
}

/**
 * Atomically claims the per-email resend cooldown (SET NX EX).
 * True when this caller won the claim (no recent request); false when a
 * request already happened inside the cooldown window. Racing parallel
 * requests therefore yield exactly one winner — a read-then-write
 * check would let bursts through together.
 */
export async function claimCooldown(email, cooldownSeconds) {
  const result = await backend.setNxEx(
    cooldownKey(email),
    cooldownSeconds,
    JSON.stringify({ createdAt: Date.now() }),
  );
  return result !== null;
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
