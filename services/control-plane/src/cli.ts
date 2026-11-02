/**
 * Control-plane CLI.
 *   bun run src/cli.ts seed:demo           # synthetic demo Hypothesis Base + runs (LLM_PROVIDER=mock)
 *   bun run src/cli.ts worker              # worker-only process (no HTTP)
 *   bun run src/cli.ts secrets:rotate      # re-encrypt every connector secret under SECRETS_MASTER_KEY
 */
import { loadConfig } from "./config.ts";
import { makeDeps } from "./app.ts";
import { DbSecretStore } from "./secrets/store.ts";
import { seedDefaults, seedDemo } from "./seed.ts";
import { startWorkers } from "./workers.ts";

const cmd = process.argv[2];
try {
  if (cmd === "seed:demo") {
    const cfg = loadConfig({ ...process.env, AUTH_MODE: process.env.AUTH_MODE ?? "dev" });
    await seedDemo(cfg, makeDeps(cfg).secrets);
  } else if (cmd === "worker") {
    const cfg = loadConfig({ ...process.env, AUTH_MODE: process.env.AUTH_MODE ?? "dev" });
    const deps = makeDeps(cfg);
    await deps.bus.start();
    await seedDefaults();
    const stop = await startWorkers(cfg, deps.secrets, deps.bus);
    const shutdown = async () => { await stop(); await deps.bus.stop(); process.exit(0); };
    process.on("SIGINT", () => void shutdown());
    process.on("SIGTERM", () => void shutdown());
    await new Promise(() => {});
  } else if (cmd === "secrets:rotate") {
    const cfg = loadConfig({ ...process.env, AUTH_MODE: process.env.AUTH_MODE ?? "dev" });
    console.log(`re-encrypted ${await new DbSecretStore(cfg.secrets.key, cfg.secrets.oldKeys).rotateAll("cli")} secrets`);
  } else {
    console.log("usage: seed:demo | worker | secrets:rotate");
    process.exit(1);
  }
  if (cmd !== "worker") process.exit(0);
} catch (e) {
  console.error("error:", e instanceof Error ? e.message : e);
  process.exit(1);
}
