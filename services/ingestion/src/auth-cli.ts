/**
 * Issue an API token (no database needed). Prints the token ONCE and the entry to append to the
 * ANALYST_TOKENS_FILE JSON array — the file stores only the token's SHA-256.
 *
 *   bun run src/auth-cli.ts --id alice@example.invalid --roles analyst --repos "example/apps/foo,example/apps/*"
 */
import { issueToken, type Role } from "./auth.ts";

const arg = (n: string) => { const i = process.argv.indexOf(`--${n}`); return i >= 0 ? process.argv[i + 1] : undefined; };
const id = arg("id"), roles = arg("roles"), repos = arg("repos");
if (!id || !roles || !repos) {
  console.error("usage: --id <principal> --roles viewer|analyst|admin|ingest[,…] --repos <path|group/*|*>[,…] [--name <display name>]");
  process.exit(1);
}
try {
  const { token, entry } = issueToken({ id, name: arg("name"), roles: roles.split(",").map((r) => r.trim()) as Role[], repos: repos.split(",").map((r) => r.trim()).filter(Boolean) });
  console.log(`token (shown once — give it to ${id}):\n  ${token}\n\nappend to ANALYST_TOKENS_FILE:\n  ${JSON.stringify(entry)}`);
} catch (e) {
  console.error("error:", e instanceof Error ? e.message : e);
  process.exit(1);
}
