// Loads server/.env into process.env (existing env vars win).
// Imported first from index.js so every other module sees the values.
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

try {
  process.loadEnvFile(join(dirname(fileURLToPath(import.meta.url)), "..", ".env"));
} catch {
  // No .env file — rely on the process environment (12-factor style).
}
