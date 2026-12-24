#!/usr/bin/env bash
# Starts local PostgreSQL (port 5432) and Redis (port 6379) from server/.tools
# with data in server/.data/. Creates the app database on first run.
# Override ports/user/db via env: PGPORT, REDISPORT, PGUSER_APP, PGDB.
set -euo pipefail

cd "$(dirname "$0")/.."
TOOLS="$PWD/.tools"
DATA="$PWD/.data"
mkdir -p "$DATA"
PG_BIN="$TOOLS/postgres/bin"
REDIS_SERVER="$TOOLS/redis/src/redis-server"
REDIS_CLI="$TOOLS/redis/src/redis-cli"
PGPORT="${PGPORT:-5432}"
REDISPORT="${REDISPORT:-6379}"
PGUSER_APP="${PGUSER_APP:-reru}"
PGDB="${PGDB:-reru_auth}"
PGHOME="$DATA/postgres"

if [ ! -x "$PG_BIN/postgres" ] || [ ! -x "$REDIS_SERVER" ]; then
  echo "[db-up] binaries missing — running npm run db:setup first" >&2
  bash scripts/db-setup.sh
fi

# --- PostgreSQL ---
if [ ! -d "$PGHOME/base" ]; then
  echo "[db-up] initializing postgres data dir ..."
  "$PG_BIN/initdb" -D "$PGHOME" -U "$PGUSER_APP" --auth-local=trust --auth-host=trust >/dev/null
fi
if "$PG_BIN/pg_ctl" -D "$PGHOME" status >/dev/null 2>&1; then
  echo "[db-up] postgres already running (port $PGPORT)"
else
  "$PG_BIN/pg_ctl" -D "$PGHOME" -l "$DATA/postgres.log" -o "-p $PGPORT -c listen_addresses=localhost -k $DATA" start >/dev/null
  echo "[db-up] postgres started on port $PGPORT (log: .data/postgres.log)"
fi
# Create app database if missing (bundled binaries have no psql/createdb,
# so this goes through node_modules/pg — requires `npm install` first).
PGPORT="$PGPORT" PGUSER_APP="$PGUSER_APP" PGDB="$PGDB" node scripts/ensure-db.mjs

# --- Redis ---
if [ -f "$DATA/redis.pid" ] && kill -0 "$(cat "$DATA/redis.pid")" 2>/dev/null; then
  echo "[db-up] redis already running (port $REDISPORT)"
else
  "$REDIS_SERVER" --port "$REDISPORT" --bind 127.0.0.1 ::1 --protected-mode yes \
    --daemonize yes --dir "$DATA" --dbfilename redis.rdb --appendonly yes \
    --pidfile "$DATA/redis.pid" --logfile "$DATA/redis.log"
  echo "[db-up] redis started on port $REDISPORT (log: .data/redis.log)"
fi

echo "[db-up] ready: postgres://$PGUSER_APP@localhost:$PGPORT/$PGDB  redis://localhost:$REDISPORT"
