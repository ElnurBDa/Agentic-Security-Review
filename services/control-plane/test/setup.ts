// Preloaded by bunfig.toml: an in-process Postgres (PGlite) with every migration — or, with
// TEST_DATABASE_URL, a real server — the offline mock provider, and GitLab pointed at a dead port.
import { prepareTestDatabase } from "../../ingestion/test/pg.ts";

process.env.LLM_PROVIDER = "mock";
process.env.GITLAB_URL = "http://127.0.0.1:9";
await prepareTestDatabase();
