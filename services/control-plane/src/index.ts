/**
 * Control-plane entry point: API + web app + (optionally) workers in one process.
 *
 *   AUTH_MODE=dev LLM_PROVIDER=mock bun run src/index.ts          # local, everything in one process
 *   WORKERS=off …                                                 # API-only replica
 *   bun run src/cli.ts worker                                     # worker-only replica
 *
 * SIGINT/SIGTERM: stop accepting work, let running jobs reach their lease boundary, exit.
 */
import { loadConfig } from "./config.ts";
import { makeControlPlane, makeDeps } from "./app.ts";
import { seedDefaults } from "./seed.ts";
import { syncGitlabEnv } from "./connectors/service.ts";
import { hydrateGatewayEnv } from "./settings/registry.ts";
import { startWorkers } from "./workers.ts";

const config = loadConfig();
const deps = makeDeps(config);
await deps.bus.start();
await seedDefaults();
if (await hydrateGatewayEnv(config.secrets)) console.log("[control-plane] built-in gateway models use a configured gateway connection (no LLM_API_KEY in env)");
if (await syncGitlabEnv(deps.secrets)) console.log("[control-plane] source fetching uses the GitLab connector's stored token (no GITLAB_TOKEN in env)");
const app = makeControlPlane(deps).listen({ port: config.port, hostname: config.host });
console.log(`[control-plane] http://${config.host}:${config.port}  auth=${config.auth.mode}${config.auth.mode === "dev" ? " (LOCAL PROTOTYPE — NO AUTHENTICATION)" : ""}  web=${config.webDist ?? "off"}  secrets=${deps.secrets.available ? "on" : "off"}  paid=${config.paid.enabled ? "on" : "off"}`);
const stopWorkers = await startWorkers(config, deps.secrets, deps.bus);

let stopping = false;
const shutdown = async (sig: string) => {
  if (stopping) return;
  stopping = true;
  console.log(`[control-plane] ${sig}: draining…`);
  await stopWorkers();
  await app.stop();
  await deps.bus.stop();
  process.exit(0);
};
process.on("SIGINT", () => void shutdown("SIGINT"));
process.on("SIGTERM", () => void shutdown("SIGTERM"));
