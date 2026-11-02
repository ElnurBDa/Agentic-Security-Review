/**
 * Test-database selection, shared by every package's test preload.
 *
 *  · default: `pglite:memory` — in-process Postgres (WASM), migrations applied by src/db/index.ts.
 *  · `TEST_DATABASE_URL=postgres://…/<name>_test`: a REAL Postgres server (CI service, local docker).
 *    The database is wiped (public + drizzle schemas) and every drizzle migration applied before any
 *    test module loads `db`, so the same suites run unchanged against a server.
 *
 * Wiping is destructive, so a URL whose database name does not end in `_test` is refused.
 */
import { fileURLToPath } from "node:url";

export async function prepareTestDatabase(): Promise<void> {
  const url = process.env.TEST_DATABASE_URL;
  if (!url) {
    process.env.DATABASE_URL = "pglite:memory";
    return;
  }
  const name = new URL(url).pathname.replace(/^\//, "");
  if (!/_test$/.test(name)) {
    throw new Error(`TEST_DATABASE_URL must name a database ending in "_test" (got "${name}") — it is wiped before the run`);
  }
  const { default: postgres } = await import("postgres");
  const { drizzle } = await import("drizzle-orm/postgres-js");
  const { migrate } = await import("drizzle-orm/postgres-js/migrator");
  const sql = postgres(url, { max: 1, onnotice: () => {} });
  try {
    await sql.unsafe("drop schema if exists drizzle cascade; drop schema if exists public cascade; create schema public;");
    await migrate(drizzle(sql), { migrationsFolder: fileURLToPath(new URL("../drizzle/", import.meta.url)) });
  } finally {
    await sql.end();
  }
  process.env.DATABASE_URL = url;
}

/** True when the suite is running against a real Postgres server (not PGlite). */
export const usingRealPostgres = (): boolean => !!process.env.TEST_DATABASE_URL;

/** The error a promise rejects with (or null). Used instead of `expect(p).rejects`: under bun:test that
 *  hangs on promises settled by postgres-js socket I/O (real-Postgres CI job), never on PGlite. */
export async function rejectionOf(p: PromiseLike<unknown>): Promise<Error | null> {
  try { await p; return null; } catch (e) { return e as Error; }
}
