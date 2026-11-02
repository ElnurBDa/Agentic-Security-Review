// Preloaded by bunfig.toml: tests run against an in-process Postgres (PGlite, WASM) with every
// drizzle migration applied — no server needed. See src/db/index.ts. Set TEST_DATABASE_URL to run
// the same suites against a real Postgres server instead (see test/pg.ts).
import { prepareTestDatabase } from "./pg.ts";

await prepareTestDatabase();
