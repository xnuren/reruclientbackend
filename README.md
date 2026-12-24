# reru-auth — backend server

Standalone Node/Express + **Better Auth** API for the dashboard
frontend (port `4000`). Passwordless **magic-link** auth: Better Auth
owns users, sessions, and single-use tokens in **Postgres**; **Redis**
holds resend-cooldown claims, hourly counters, and (development only)
the dev-link stash. A thin wrapper layer adds Turnstile checks,
cooldowns, hourly caps, and enumeration resistance in front of Better
Auth's magic-link plugin — the plugin's own direct issuance endpoint
is disabled (see Security), so the wrapper is the only way to request
a link over HTTP.

## Quick start

**Prerequisites:** Node.js **>= 22** (`engines` in `package.json`) and
npm. No Homebrew/Docker needed for local Postgres/Redis — the bundled
binaries are downloaded on demand.

```bash
cp .env.example .env   # then fill in real values (see Configuration)
npm install
npm run db:setup       # one-time: downloads Postgres + builds Redis into .tools/
npm run db:up          # Postgres :5432 + Redis :6379 (data in .data/)
npm run dev            # API on :4000 (auto-loads .env; tables auto-created)
```

Stop the local databases with `npm run db:down`. Check liveness anytime
with `curl http://localhost:4000/health`.

In development only (`NODE_ENV=development` exactly, plus
`ALLOW_DEV_OTP=true`, both defaults in `.env.example`) the sign-in link
is returned by the wrapper API as `devMagicLink` and logged by the
mailer — no SMTP account needed locally. In every other mode those
shortcuts are off.

## Flow

1. `POST /api/auth/magic-link/request` (wrapper) — Turnstile-verified
   (same gate on `/resend`: the frontend must send a fresh
   `turnstileToken` there too); Better Auth emails a temporary sign-in
   link (15-minute expiry, single-use, hashed at rest). Abuse limits,
   all counted identically for existing and unknown addresses: an
   atomic 30s per-email cooldown claim (`SET NX EX` — parallel bursts
   get exactly one winner), and rolling-hour caps of 10 links per
   (IP, email) pair, 30 per email globally, and 60 per IP across all
   addresses — past any cap, requests fail with 429
   `MULTIPLE_ATTEMPTS` ("Multiple Attempts Error") and nothing is sent
   until the window resets. The IP-aware pairing means one client
   cannot burn a victim's whole allowance and lock them out. The
   browser JWE-encrypts the email (`{email, generationtime, jti}`,
   RSA-OAEP-256/A256GCM to the public cert embedded in the frontend
   (static keypair) — Adyen-style, mirrored from the
   main reru + goapi validator); the wrapper decrypts server-side
   (`src/email-crypto.js`, private key in `secure/`, gitignored) with
   ±5-minute freshness and Redis JTI replay rejection (a `jti` is
   required on JWE payloads). Note that layer is privacy hygiene, not
   a security boundary — plaintext is still accepted for non-browser
   callers, exactly like the validator. Enumeration-
   resistant: for login, unknown emails get the identical response
   and cooldown but no email/token — the existence decision is
   server-side only, the email send is fire-and-forget (a slow SMTP
   server must not leak existence through response timing), and
   unknown-email requests return just as fast.
2. User opens the link → Better Auth's
   `GET /api/auth/magic-link/verify?token=…` consumes the token,
   signs in (login) or creates the account + signs in (signup), sets
   the session cookie, and 302-redirects to the frontend
   (`?signed_up=1` for new accounts). Failures redirect back with
   `?error=INVALID_TOKEN`.

Sessions last 30 days (`updateAge` 1 day) — see `src/bauth.js`.

## Databases

| Store    | Holds                                                                 | Code               |
| -------- | --------------------------------------------------------------------- | ------------------ |
| Postgres | Better Auth tables: `user`, `session`, `account`, `verification`      | `src/bauth.js`, `src/db.js` |
| Redis    | Cooldown claims, hourly counters, JTI log, dev-link stash (development only) — Upstash REST when `UPSTASH_REDIS_REST_URL`+`_TOKEN` are set, else local TCP Redis | `src/magic-store.js` |

Local dev runs real binaries under `.tools/` with data in `.data/`
(both gitignored — see `scripts/db-setup.sh` / `scripts/db-up.sh`).
Override the local ports/user/db with `PGPORT`, `REDISPORT`,
`PGUSER_APP`, `PGDB`. Postgres and Redis ports are `5432`/`6379` by
default.

In production, point `DATABASE_URL` / `REDIS_URL` (or the Upstash pair)
at managed instances, set `BETTER_AUTH_SECRET`, `BETTER_AUTH_URL`, and
real `SMTP_*` (without SMTP links cannot be delivered, and the server
refuses to log them), and — if the API runs on a subdomain —
`COOKIE_DOMAIN=.reru.io` so the session cookie reaches the dashboard.
Behind a reverse proxy, set `TRUST_PROXY` to the hop count so per-IP
limits see the real client IP (see Configuration).

## Configuration

Copy `.env.example` to `.env` (auto-loaded at boot by `src/env.js`;
real environment variables win over the file). Key values:

| Variable | Required | Default / notes |
| -------- | -------- | --------------- |
| `PORT` | No | `4000` |
| `NODE_ENV` | **Yes — set explicitly** | `production` in prod. Dev shortcuts (Turnstile skip, `devMagicLink`, insecure secret fallback, link logging) apply ONLY when the value is exactly `development`; unset/mistyped values fail closed |
| `BETTER_AUTH_SECRET` | **Yes, unless `NODE_ENV=development`** (server exits without it) | Generate with `openssl rand -hex 32` |
| `BETTER_AUTH_URL` | Recommended in prod | Falls back to `MAGIC_LINK_BASE_URL`, then `http://localhost:<PORT>` |
| `DATABASE_URL` | No (local default exists) | `postgres://reru@localhost:5432/reru_auth` |
| `REDIS_URL` | No | `redis://localhost:6379` |
| `UPSTASH_REDIS_REST_URL` + `UPSTASH_REDIS_REST_TOKEN` | Alternative to `REDIS_URL` | When both are set, Upstash REST takes precedence |
| `FRONTEND_ORIGIN` | No | `http://localhost:3000`; comma-separated list allowed |
| `TRUST_PROXY` | Only behind a trusted proxy | Hop count (e.g. `1`), `true`/`false`, or proxy address list. Leave unset when directly exposed — clients could spoof `X-Forwarded-For` to defeat per-IP limits |
| `COOKIE_DOMAIN` | Only on a subdomain of the dashboard | e.g. `.reru.io` |
| `TURNSTILE_SECRET_KEY` | **Yes, in production** | Required by both `/request` and `/resend`. Skipped only in development; refused (503) in every other mode when unset |
| `ALLOW_DEV_OTP` | No | Must be exactly `true` (with `NODE_ENV=development`) to expose `devMagicLink`; anything else disables it |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASS`, `SMTP_FROM` | **Yes, in production** | Without `SMTP_HOST`, links are undeliverable — logged only in development, never in production |
| `EMAIL_ENCRYPTION_CERT_PATH` / `EMAIL_ENCRYPTION_KEY_PATH` | No | Default to `secure/validator-encryption.crt` / `.key` |

Full annotated template: [`.env.example`](.env.example).

## Security & secrets

This repo is safe to share **only because** [`.gitignore`](.gitignore)
keeps every secret out of version control. Never force-add an ignored
file (`git add -f`) — if a secret is committed by mistake, treat it as
compromised and rotate it.

Issuance hardening (in `src/bauth.js` / `src/routes.js`): Better Auth's
own `POST /api/auth/sign-in/magic-link` endpoint is disabled
(`disabledPaths`), so Turnstile, the atomic cooldown, the hourly caps,
and the enumeration guard cannot be bypassed by calling it directly —
it returns 404. Server-side issuance (`auth.api.signInMagicLink`, used
by the wrapper) and the verify endpoint are unaffected. Raw sign-in
links are never persisted outside development (the `ba:devlink:` Redis
stash exists only when `NODE_ENV=development` and
`ALLOW_DEV_OTP=true`), preserving hashed token storage.

| Path | Tracked? | Why |
| ---- | -------- | --- |
| `.env`, `.env.*` | ❌ ignored | Real config/secrets (only `.env.example` placeholders are tracked) |
| `secure/validator-encryption.key` | ❌ ignored (`secure/*`) | RSA **private** key that decrypts browser-encrypted emails |
| `secure/validator-encryption.crt` | ✅ tracked (`!secure/validator-encryption.crt`) | **Public** cert only — safe to publish; the frontend embeds it |
| `*.key`, `*.pem`, `*.p12`, `*.pfx`, credential JSON | ❌ ignored | Key material / cloud credentials, wherever they appear |
| `.tools/`, `.data/`, `node_modules/` | ❌ ignored | Downloaded binaries + local database data (may contain user rows) |

Provisioning the email-encryption keypair:

1. The cert/keypair is static (the frontend embeds the cert directly —
   no runtime fetch needed). Generate once, keep the private key
   **out of git**, and deliver it to each server out-of-band (secret
   manager / encrypted volume), never by commit, email, or chat.
2. On the server: place it at `secure/validator-encryption.key` (or set
   `EMAIL_ENCRYPTION_KEY_PATH`), then restrict permissions:
   `chmod 600 secure/validator-encryption.key`.
3. Rotation means generating a new keypair, embedding the new public
   cert in the next frontend build, and deploying the new private key
   — old encrypted payloads (valid for ±5 minutes) simply expire.

Production checklist: `NODE_ENV=production` (explicitly — never copy
`.env.example`'s `development` to a server), a fresh
`BETTER_AUTH_SECRET`, `TURNSTILE_SECRET_KEY` set, real `SMTP_*` set,
real `DATABASE_URL`/Redis with credentials not committed,
`TRUST_PROXY` set correctly for your proxy topology, and
`chmod 600` on the private key.

## Endpoints

| Method | Path                          | Purpose                                                            |
| ------ | ----------------------------- | ------------------------------------------------------------------ |
| POST   | `/api/auth/magic-link/request`| Wrapper: Turnstile + cooldown + caps + enumeration guard → Better Auth emails link |
| GET    | `/api/auth/encryption-cert`   | Public X.509 cert (frontend embeds it directly — no request needed) |
| POST   | `/api/auth/magic-link/resend` | Wrapper: Turnstile (frontend sends `turnstileToken`) + replacement link (30s cooldown) |
| GET    | `/api/auth/magic-link/verify` | Better Auth: consume token, set session cookie, redirect           |
| GET    | `/api/auth/get-session`       | Better Auth: current `{session, user}` or null                     |
| POST   | `/api/auth/sign-out`          | Better Auth: destroy session, clear cookie                         |
| GET    | `/health`                     | Liveness + Postgres/Redis checks                                   |

`POST /api/auth/sign-in/magic-link` (Better Auth's direct endpoint)
returns 404 by design — link issuance goes through the wrapper only.
Wrapper errors are `{ error: { code, message, ... } }`; Better Auth
endpoints return its standard shapes.

## Project structure

```
src/
  index.js         Express app: CORS, trust proxy, mounts, /health, shutdown
  routes.js        Wrapper routes: POST /magic-link/request|resend
  auth.js          Shared constants + Cloudflare Turnstile verification
  bauth.js         Better Auth instance (magic-link plugin, sessions)
  db.js            Postgres pool + Better Auth schema (auto-created)
  magic-store.js   Redis/Upstash store: atomic cooldown claim, Lua hourly counters, JTI log
  email-crypto.js  JWE decrypt (RSA-OAEP-256/A256GCM) + replay check
  mailer.js        Magic-link email via SMTP (logs links in development only when SMTP unset)
  env.js           Loads .env at boot (imported first)
scripts/           db:setup / db:up / db:down for local Postgres+Redis
secure/            Email-encryption keypair (private key gitignored)
.env.example       Placeholder configuration template (safe to commit)
.gitignore         Ignored files — secrets, .env, secure/* keys (see above)
.gitattributes     Line-ending (LF) + binary rules, companion to .gitignore
```

## Scripts

| Script | What it does |
| ------ | ------------ |
| `npm run dev` | Start the API with `node --watch` on `PORT` (default 4000) |
| `npm start` | Start the API without watch mode |
| `npm run db:setup` | One-time: download Postgres + build Redis into `.tools/` |
| `npm run db:up` | Start local Postgres (`:5432`) + Redis (`:6379`), data in `.data/` |
| `npm run db:down` | Stop both local databases |

`db:up` auto-runs `db:setup` if the binaries are missing, and creates
the app database (`reru_auth`) on first run. Tables are created
`IF NOT EXISTS` on API boot (`src/db.js`).
