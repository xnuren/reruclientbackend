#!/usr/bin/env bash
# Stops the local PostgreSQL + Redis started by scripts/db-up.sh.
set -euo pipefail

cd "$(dirname "$0")/.."
TOOLS="$PWD/.tools"
DATA="$PWD/.data"
PG_BIN="$TOOLS/postgres/bin"
REDIS_CLI="$TOOLS/redis/src/redis-cli"
REDISPORT="${REDISPORT:-6379}"

if [ -x "$PG_BIN/pg_ctl" ] && [ -d "$DATA/postgres" ]; then
  "$PG_BIN/pg_ctl" -D "$DATA/postgres" stop -m fast >/dev/null 2>&1 && echo "[db-down] postgres stopped" || echo "[db-down] postgres was not running"
fi
if [ -x "$REDIS_CLI" ] && "$REDIS_CLI" -p "$REDISPORT" ping >/dev/null 2>&1; then
  "$REDIS_CLI" -p "$REDISPORT" shutdown >/dev/null 2>&1 && echo "[db-down] redis stopped"
else
  echo "[db-down] redis was not running"
fi
