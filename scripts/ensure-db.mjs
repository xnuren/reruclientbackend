// Creates the application database if it does not exist yet.
// Used by scripts/db-up.sh (the bundled Postgres binaries ship no psql/createdb).
import pg from "pg";

const port = Number(process.env.PGPORT ?? 5432);
const user = process.env.PGUSER_APP ?? "reru";
const database = process.env.PGDB ?? "reru_auth";

for (const value of [user, database]) {
  if (!/^[A-Za-z0-9_]+$/.test(value)) {
    console.error("[ensure-db] PGUSER_APP/PGDB may only contain letters, digits, underscores");
    process.exit(1);
  }
}

const client = new pg.Client({ host: "localhost", port, user, database: "postgres" });
await client.connect();
try {
  const { rowCount } = await client.query("SELECT 1 FROM pg_database WHERE datname = $1", [database]);
  if (rowCount === 0) {
    await client.query(`CREATE DATABASE "${database}"`);
    console.log(`[ensure-db] created database ${database}`);
  } else {
    console.log(`[ensure-db] database ${database} already exists`);
  }
} finally {
  await client.end();
}
