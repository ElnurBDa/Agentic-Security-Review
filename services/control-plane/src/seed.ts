/**
 * Seeding. `seedDefaults` runs at every start (idempotent): built-in playbooks, the first-rollout
 * disposition policy, without importing external benchmark data. `seedDemo` loads the synthetic demo
 * Hypothesis Base and makes it look lived-in — connectors, a finished production run, an experiment
 * — by running the REAL pipeline (planner → jobs → worker → runner → disposition) on the offline mock.
 */
import { eq, sql } from "drizzle-orm";
import { db, schema } from "@agentic-security-review/ingestion/db";
import { persistParsedScan } from "@agentic-security-review/ingestion/pipeline";
import { currentDatabaseName, patchRepositoryMetadata } from "@agentic-security-review/ingestion/queries";
import { DEMO_REPOS, demoProjectId, demoScans } from "@agentic-security-review/adjudicator/demo";
import { processOne } from "@agentic-security-review/adjudicator/jobs";
import type { ControlPlaneConfig } from "./config.ts";
import type { SecretStore } from "./secrets/store.ts";
import { seedPlaybooks } from "./playbooks/service.ts";
import { activePolicy, approveAction, rejectAction } from "./disposition/service.ts";
import { createConnector } from "./connectors/service.ts";
import { createRun } from "./runs/service.ts";
import { coordinateRuns, disposePending } from "./runs/coordinator.ts";
import { createComposed, syncComposed } from "./strategies/service.ts";
import { templateOf } from "@agentic-security-review/strategy-graph";

export async function seedDefaults() {
  await seedPlaybooks();
  await activePolicy();
}

async function drain(log: (m: string) => void, maxJobs = 2000) {
  for (let i = 0; i < maxJobs; i++) {
    const r = await processOne({ workerId: "seed", leaseMs: 30_000 });
    if (!r.ran) break;
    if (i % 25 === 0) log(`  … ${i + 1} jobs executed`);
  }
  await coordinateRuns();
}

export async function seedDemo(cfg: ControlPlaneConfig, secrets: SecretStore, log: (m: string) => void = console.log) {
  if ((await currentDatabaseName()).endsWith("_eval")) throw new Error("seed:demo refuses the evaluation database");
  if (process.env.LLM_PROVIDER !== "mock") throw new Error("seed:demo runs the pipeline on the offline mock — set LLM_PROVIDER=mock");
  await seedDefaults();
  log("ingesting the demo Hypothesis Base …");
  let obs = 0;
  for (const s of demoScans()) obs += (await persistParsedScan(s)).observations;
  for (const r of DEMO_REPOS) await patchRepositoryMetadata(`demo/${r.slug}`, { fixture: true, demo: true, gitlabProjectId: demoProjectId(r.slug), title: r.title, note: "synthetic demo data — not a live scan" });
  log(`  ${obs} observations across ${DEMO_REPOS.length} repositories`);

  log("configuring demo connectors …");
  const mk = async (definitionKey: string, name: string, config: Record<string, unknown>, sec?: Record<string, string>, schedule?: string) => {
    try { await createConnector({ definitionKey, name, config, secrets: secrets.available ? sec : undefined, schedule }, secrets, "user:demo-seed"); }
    catch (e) { log(`  (skipped ${name}: ${e instanceof Error ? e.message : e})`); }
  };
  if (secrets.available) {
    await mk("fortify-ssc", "Fortify SSC (demo)", { baseUrl: "https://ssc.demo.invalid/api/v1", fetchTraces: true }, { token: "demo" }, "0 2 * * *");
    await mk("sonatype-iq", "Sonatype IQ (demo)", { baseUrl: "https://iq.demo.invalid" }, { username: "demo", password: "demo-passcode" }, "30 2 * * *");
    await mk("gitlab", "GitLab (demo)", { baseUrl: "https://gitlab.demo.invalid" }, { token: "glpat-demo" });
  }
  await mk("sarif", "Semgrep CI", { tool: "semgrep", findingClass: "sast" });
  await mk("sarif", "CodeQL nightly", { tool: "codeql", findingClass: "sast" });
  await mk("sarif", "Trivy (containers + IaC)", { tool: "trivy", findingClass: "iac" });
  await mk("sarif", "gitleaks", { tool: "gitleaks", findingClass: "secret" });
  await mk("agentic-reviewer", "Phase-2 code reviewer", { agentName: "code-review", scope: "Python + TypeScript services · injection and authz specialists" });
  await db.update(schema.connector).set({ status: "healthy", lastSyncAt: sql`now() - interval '3 hours'`, lastSyncStatus: "push:succeeded" })
    .where(sql`${schema.connector.definitionKey} in ('sarif') and ${schema.connector.status} = 'never_synced'`);

  log("a composed strategy draft …");
  await createComposed({ name: "Cheap filter → NOW", description: "b0 clears confident FPs below high severity; everything else gets the blind-neutral debate.", basedOn: "c1-tiered", graph: {
    ...templateOf("c1-tiered")!,
    nodes: templateOf("c1-tiered")!.nodes.map((n) => n.id === "gate" ? { ...n, params: { outcomes: ["refuted_fp"], minConfidence: 0.85, blockAtOrAbove: "high", blockTraceStepsAtLeast: 4 } } : n).filter((n) => n.id !== "debate" && n.id !== "judge").concat([{ id: "now", kind: "builtin", title: "Blind-neutral debate", params: { strategy: "now-blind-neutral", samples: 1 } }]),
    edges: [
      { id: "e1", source: "start", target: "tier1" }, { id: "e2", source: "tier1", target: "gate" },
      { id: "e3", source: "gate", sourcePort: "yes", target: "cleared" }, { id: "e4", source: "gate", sourcePort: "no", target: "now" }, { id: "e5", source: "now", target: "verdict" },
    ],
  } }, "user:demo-seed").catch((e) => log(`  (strategy skipped: ${e instanceof Error ? e.message : e})`));
  await syncComposed();

  log("running a production validation with the default playbook (offline mock) …");
  const prod = await createRun({ name: "Nightly · payments-api + customer-portal", mode: "production", scope: { filter: { repos: (await db.select({ id: schema.repository.id }).from(schema.repository).where(sql`${schema.repository.pathWithNamespace} in ('demo/payments-api', 'demo/customer-portal')`)).map((r) => r.id), review: "unreviewed" } }, route: {} }, "all", cfg, "user:demo-seed");
  log(`  ${prod.enqueued} jobs`);
  await drain(log);
  await disposePending(secrets, 2000);
  // a lived-in review queue: some approvals recorded (shadow — nothing written), a few rejected
  const awaiting = await db.select({ id: schema.dispositionAction.id }).from(schema.dispositionAction).where(eq(schema.dispositionAction.state, "awaiting_approval")).limit(15);
  for (const [i, a] of awaiting.entries()) {
    if (i < 10) await approveAction(a.id, { actor: "user:demo-analyst", isAdmin: false, note: "Checked the cited code — not exploitable as deployed." }, secrets);
    else if (i < 13) await rejectAction(a.id, { actor: "user:demo-analyst", note: "Keep open — the sanitizer is not on every path." });
  }

  log("an experiment: b0-single vs c1-tiered on hr-onboarding …");
  const [hr] = await db.select({ id: schema.repository.id }).from(schema.repository).where(eq(schema.repository.pathWithNamespace, "demo/hr-onboarding"));
  for (const strategy of ["b0-single", "c1-tiered"]) {
    const r = await createRun({ name: `Experiment · ${strategy} · hr-onboarding`, mode: "experiment", scope: { filter: { repos: [hr!.id] } }, route: { strategy } }, "all", cfg, "user:demo-seed");
    log(`  ${strategy}: ${r.enqueued} jobs`);
    await drain(log);
  }
  log("demo data ready.");
}
