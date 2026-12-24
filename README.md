# reru-auth — backend server

Standalone Node/Express + **Better Auth** API for the dashboard
frontend (port `4000`). Passwordless **magic-link** auth: Better Auth
owns users, sessions, and single-use tokens in **Postgres**; **Redis**
holds only resend-cooldown markers and the dev-link stash. A thin
wrapper layer adds Turnstile checks, cooldowns, and enumeration
resistance in front of Better Auth's magic-link plugin.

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

In development (`ALLOW_DEV_OTP=true`, the default in `.env.example`)
the sign-in link is returned by the wrapper API as `devMagicLink` and
logged by the mailer — no SMTP account needed locally.

## Flow

1. `POST /api/auth/magic-link/request` (wrapper) — Turnstile-verified;
   Better Auth emails a temporary sign-in link (15-minute expiry,
   single-use, hashed at rest, 30s resend cooldown; hard cap of 10
   link emails per email per rolling hour — past it, requests fail
   with 429 `MULTIPLE_ATTEMPTS` ("Multiple Attempts Error") and
   nothing is sent until the window resets). The browser
   JWE-encrypts the email (`{email, generationtime, jti}`,
   RSA-OAEP-256/A256GCM to the public cert embedded in the frontend
   (static keypair) — Adyen-style, mirrored from the
   main reru + goapi validator); the wrapper decrypts server-side
   (`src/email-crypto.js`, private key in `secure/`, gitignored) with
   ±5-minute freshness and Redis JTI replay rejection. Plaintext is
   still accepted for non-browser callers. Enumeration-
   resistant: for login, unknown emails get the identical response
   and cooldown but no email/token — the existence decision is
   server-side only, and sending never blocks the response.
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
| Redis    | Cooldown markers + dev-link stash — Upstash REST when `UPSTASH_REDIS_REST_URL`+`_TOKEN` are set, else local TCP Redis | `src/magic-store.js` |

Local dev runs real binaries under `.tools/` with data in `.data/`
(both gitignored — see `scripts/db-setup.sh` / `scripts/db-up.sh`).
Override the local ports/user/db with `PGPORT`, `REDISPORT`,
`PGUSER_APP`, `PGDB`. Postgres and Redis ports are `5432`/`6379` by
default.

In production, point `DATABASE_URL` / `REDIS_URL` (or the Upstash pair)
at managed instances, set `BETTER_AUTH_SECRET` and `BETTER_AUTH_URL`,
and — if the API runs on a subdomain — `COOKIE_DOMAIN=.reru.io` so
the session cookie reaches the dashboard.

## Configuration

Copy `.env.example` to `.env` (auto-loaded at boot by `src/env.js`;
real environment variables win over the file). Key values:

| Variable | Required | Default / notes |
| -------- | -------- | --------------- |
| `PORT` | No | `4000` |
| `NODE_ENV` | No | Set `production` in prod — disables dev link, placeholder Turnstile token, and the insecure secret fallback |
| `BETTER_AUTH_SECRET` | **Yes, in production** (server exits without it) | Generate with `openssl rand -hex 32` |
| `BETTER_AUTH_URL` | Recommended in prod | Falls back to `MAGIC_LINK_BASE_URL`, then `http://localhost:<PORT>` |
| `DATABASE_URL` | No (local default exists) | `postgres://reru@localhost:5432/reru_auth` |
| `REDIS_URL` | No | `redis://localhost:6379` |
| `UPSTASH_REDIS_REST_URL` + `UPSTASH_REDIS_REST_TOKEN` | Alternative to `REDIS_URL` | When both are set, Upstash REST takes precedence |
| `FRONTEND_ORIGIN` | No | `http://localhost:3000`; comma-separated list allowed |
| `COOKIE_DOMAIN` | Only on a subdomain of the dashboard | e.g. `.reru.io` |
| `TURNSTILE_SECRET_KEY` | **Yes, in production** | Without it, verification is skipped in dev and refused (503) in prod |
| `ALLOW_DEV_OTP` | No | Dev only; set `false` to hide `devMagicLink` outside prod |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASS`, `SMTP_FROM` | Only to send real email | Without `SMTP_HOST`, links are logged, not sent |
| `EMAIL_ENCRYPTION_CERT_PATH` / `EMAIL_ENCRYPTION_KEY_PATH` | No | Default to `secure/validator-encryption.crt` / `.key` |

Full annotated template: [`.env.example`](.env.example).

## Security & secrets

This repo is safe to share **only because** [`.gitignore`](.gitignore)
keeps every secret out of version control. Never force-add an ignored
file (`git add -f`) — if a secret is committed by mistake, treat it as
compromised and rotate it.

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

Production checklist: `NODE_ENV=production`, a fresh
`BETTER_AUTH_SECRET`, `TURNSTILE_SECRET_KEY` set, real
`DATABASE_URL`/Redis with credentials not committed, `SMTP_*` set (or
links only logged — not usable), and `chmod 600` on the private key.

## Endpoints

| Method | Path                          | Purpose                                                            |
| ------ | ----------------------------- | ------------------------------------------------------------------ |
| POST   | `/api/auth/magic-link/request`| Wrapper: Turnstile + cooldown + enumeration guard → Better Auth emails link |
| GET    | `/api/auth/encryption-cert`   | Public X.509 cert (frontend embeds it directly — no request needed) |
| POST   | `/api/auth/magic-link/resend` | Wrapper: replacement link (30s cooldown)                           |
| GET    | `/api/auth/magic-link/verify` | Better Auth: consume token, set session cookie, redirect           |
| GET    | `/api/auth/get-session`       | Better Auth: current `{session, user}` or null                     |
| POST   | `/api/auth/sign-out`          | Better Auth: destroy session, clear cookie                         |
| GET    | `/health`                     | Liveness + Postgres/Redis checks                                   |

Wrapper errors are `{ error: { code, message, ... } }`; Better Auth
endpoints return its standard shapes.

## Project structure

```
src/
  index.js         Express app: CORS, mounts, /health, graceful shutdown
  routes.js        Wrapper routes: POST /magic-link/request|resend
  auth.js          Shared constants + Cloudflare Turnstile verification
  bauth.js         Better Auth instance (magic-link plugin, sessions)
  db.js            Postgres pool + Better Auth schema (auto-created)
  magic-store.js   Redis/Upstash store: cooldowns, hourly cap, JTI log
  email-crypto.js  JWE decrypt (RSA-OAEP-256/A256GCM) + replay check
  mailer.js        Magic-link email via SMTP (logs in dev when unset)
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
