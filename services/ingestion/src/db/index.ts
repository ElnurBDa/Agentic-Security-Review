import { drizzle, type PostgresJsDatabase } from "drizzle-orm/postgres-js";
import postgres from "postgres";
import * as schema from "./schema.ts";

const url = process.env.DATABASE_URL;
if (!url) throw new Error("DATABASE_URL is not set");

/** `pglite:` (tests only) runs an in-process Postgres (WASM) with every migration applied, so DB
 *  behaviour — partial unique indexes, guards, upserts — is tested without a server. The two
 *  drivers share drizzle's query-builder API; the cast keeps one `db` type for callers. */
async function pgliteDb(): Promise<PostgresJsDatabase<typeof schema>> {
  const { PGlite } = await import("@electric-sql/pglite");
  const { drizzle: drizzlePglite } = await import("drizzle-orm/pglite");
  const { readdirSync, readFileSync } = await import("node:fs");
  const client = new PGlite();
  const dir = new URL("../../drizzle/", import.meta.url);
  for (const f of readdirSync(dir).filter((n) => n.endsWith(".sql")).sort()) {
    for (const stmt of readFileSync(new URL(f, dir), "utf8").split("--> statement-breakpoint")) {
      if (stmt.trim()) await client.exec(stmt);
    }
  }
  return drizzlePglite(client, { schema }) as unknown as PostgresJsDatabase<typeof schema>;
}

export const db: PostgresJsDatabase<typeof schema> = url.startsWith("pglite:")
  ? await pgliteDb()
  : drizzle(postgres(url, { max: 10 }), { schema });
export { schema };
export type DB = typeof db;
