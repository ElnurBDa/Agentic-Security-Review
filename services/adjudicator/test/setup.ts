// Preloaded by bunfig.toml before every test file. Tests that touch the Hypothesis Base run on an
// in-process Postgres (PGlite, WASM) with every migration applied — see ingestion src/db/index.ts —
// or, with TEST_DATABASE_URL set, on a real Postgres server (ingestion test/pg.ts).
// Forcing the mock provider keeps every test offline, and GitLab is pointed at a dead local port so
// no test can reach a live source server.
import { prepareTestDatabase } from "../../ingestion/test/pg.ts";

process.env.LLM_PROVIDER = "mock";
process.env.GITLAB_URL = "http://127.0.0.1:9";
await prepareTestDatabase();
