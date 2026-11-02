/**
 * Synthetic-only local preview, isolated from .env, real databases and benchmark archives.
 * Run from the repo root: bun --no-env-file scripts/demo-preview.ts
 * Uses an ephemeral PGlite database; stopping the process discards the demo data.
 */
import { randomBytes } from "node:crypto";
import { resolve } from "node:path";

// Remove inherited credentials and integration settings before importing any application module.
const previewPort = process.env.DEMO_PORT ?? "3100";
for (const name of Object.keys(process.env)) {
  if (/^(DATABASE_|TEST_DATABASE_|POSTGRES_|PG|LLM_|OPENAI_|ANTHROPIC_|GEMINI_|ALLOW_|SSC_|IQ_|GITLAB_|OIDC_|ANALYST_|SESSION_|SECRETS_|ANALYSIS_|WORKERS$|SYNC_WORKER$|SCHEDULER$|RUN_COORDINATOR$|NODE_EXTRA_CA_CERTS$|NODE_TLS_REJECT_UNAUTHORIZED$|ARTIFACT_|MINIO_)/.test(name)) delete process.env[name];
}
Object.assign(process.env, {
  DATABASE_URL: "pglite:memory",
  AUTH_MODE: "dev",
  LLM_PROVIDER: "mock",
  ANALYSIS_PAID_PROVIDERS: "off",
  GITLAB_URL: "http://127.0.0.1:1",

  SECRETS_MASTER_KEY: randomBytes(32).toString("base64"),
  PORT: previewPort,
  PUBLIC_URL: `http://localhost:${previewPort}`,
  WEB_DIST: resolve(import.meta.dir, "../apps/web/dist"),
  SCHEDULER: "off",
  SYNC_WORKER: "off",
});

const { loadConfig } = await import("../services/control-plane/src/config.ts");
const { makeControlPlane, makeDeps } = await import("../services/control-plane/src/app.ts");
const { seedDemo } = await import("../services/control-plane/src/seed.ts");
const { startWorkers } = await import("../services/control-plane/src/workers.ts");
const config = loadConfig();
const deps = makeDeps(config);
await seedDemo(config, deps.secrets, console.log);
await deps.bus.start();
const app = makeControlPlane(deps).listen({ hostname: "127.0.0.1", port: config.port });
const stopWorkers = await startWorkers(config, deps.secrets, deps.bus);
console.log(`Synthetic demo ready: http://localhost:${config.port} — mock only; no external benchmark data.`);

let stopping = false;
async function shutdown() {
  if (stopping) return;
  stopping = true;
  await stopWorkers();
  await app.stop();
  await deps.bus.stop();
  process.exit(0);
}
process.on("SIGINT", () => void shutdown());
process.on("SIGTERM", () => void shutdown());
