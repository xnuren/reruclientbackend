#!/usr/bin/env bash
# Downloads + installs real PostgreSQL and Redis binaries into server/.tools/
# (gitignored, no sudo/Homebrew/Docker required). Idempotent: re-running is a
# no-op once binaries exist. Data lives in server/.data/ (see db-up.sh).
set -euo pipefail

cd "$(dirname "$0")/.."
TOOLS="$PWD/.tools"
mkdir -p "$TOOLS"

# --- PostgreSQL (Zonky embedded-postgres binaries, official PG builds) ---
case "$(uname -m)" in
  arm64) PG_ARTIFACT="embedded-postgres-binaries-darwin-arm64v8" ;;
  x86_64) PG_ARTIFACT="embedded-postgres-binaries-darwin-amd64" ;;
  *) echo "Unsupported architecture: $(uname -m)" >&2; exit 1 ;;
esac
PG_DIR="$TOOLS/postgres"

if [ -x "$PG_DIR/bin/postgres" ]; then
  echo "[db-setup] postgres already installed: $($PG_DIR/bin/postgres --version)"
else
  echo "[db-setup] fetching latest $PG_ARTIFACT from Maven Central ..."
  META_URL="https://repo1.maven.org/maven2/io/zonky/test/postgres/$PG_ARTIFACT/maven-metadata.xml"
  VER=$(curl -fsSL "$META_URL" | sed -n 's:.*<release>\([^<]*\)</release>.*:\1:p' | head -1)
  if [ -z "$VER" ]; then echo "[db-setup] could not resolve postgres version" >&2; exit 1; fi
  JAR_URL="https://repo1.maven.org/maven2/io/zonky/test/postgres/$PG_ARTIFACT/$VER/$PG_ARTIFACT-$VER.jar"
  curl -fsSL -o "$TOOLS/pg-binaries.jar" "$JAR_URL"
  mkdir -p "$TOOLS/pg-jar"
  unzip -oq "$TOOLS/pg-binaries.jar" -d "$TOOLS/pg-jar"
  TXZ=$(find "$TOOLS/pg-jar" -name '*.txz' | head -1)
  if [ -z "$TXZ" ]; then echo "[db-setup] no .txz inside postgres jar" >&2; exit 1; fi
  mkdir -p "$PG_DIR"
  tar -xf "$TXZ" -C "$PG_DIR"
  if [ ! -x "$PG_DIR/bin/postgres" ]; then
    # Flatttened layout fallback: move the single top-level dir's contents up.
    INNER_BIN=$(find "$PG_DIR" -maxdepth 3 -path '*/bin/postgres' -type f | head -1 || true)
    if [ -n "$INNER_BIN" ]; then
      INNER_ROOT=$(dirname "$(dirname "$INNER_BIN")")
      # shellcheck disable=SC2046
      mv "$INNER_ROOT"/bin "$INNER_ROOT"/lib "$INNER_ROOT"/share "$PG_DIR"/ 2>/dev/null || true
    fi
  fi
  chmod +x "$PG_DIR"/bin/* 2>/dev/null || true
  echo "[db-setup] postgres installed: $($PG_DIR/bin/postgres --version)"
fi

# --- Redis (built from official source tarball) ---
REDIS_DIR="$TOOLS/redis"
if [ -x "$REDIS_DIR/src/redis-server" ]; then
  echo "[db-setup] redis already installed: $($REDIS_DIR/src/redis-server --version)"
else
  echo "[db-setup] fetching redis-stable source ..."
  curl -fsSL -o "$TOOLS/redis.tar.gz" "https://download.redis.io/redis-stable.tar.gz"
  tar -xzf "$TOOLS/redis.tar.gz" -C "$TOOLS"
  REDIS_SRC=$(find "$TOOLS" -maxdepth 1 -type d -name 'redis-*' | head -1)
  if [ -z "$REDIS_SRC" ]; then echo "[db-setup] redis source dir not found" >&2; exit 1; fi
  if [ "$REDIS_SRC" != "$REDIS_DIR" ]; then mv "$REDIS_SRC" "$REDIS_DIR"; fi
  echo "[db-setup] building redis (this takes a minute) ..."
  make -C "$REDIS_DIR" -j"$(sysctl -n hw.ncpu)" BUILD_TLS=no >"$TOOLS/redis-build.log" 2>&1
  echo "[db-setup] redis installed: $($REDIS_DIR/src/redis-server --version)"
fi

echo "[db-setup] done. Start both with: npm run db:up"
