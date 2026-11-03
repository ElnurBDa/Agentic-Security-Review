/**
 * Adjudicator CLI — pluggable strategy harness + experiment runner.
 *
 *   bun run src/cli.ts strategies
 *   bun run src/cli.ts run --finding <uuid> [--strategy now-blind-neutral] [--write]
 *   bun run src/cli.ts experiment --strategies all|<csv> [--sample-fp N] [--open N] [--repo <uuid>]
 *                                 [--model qwen3-14b] [--second gpt-oss-120b] [--concurrency 3] [--batch <label>]
 *   bun run src/cli.ts report --batch <label>
 *
 * Provider via env (design rule/governance): LLM_PROVIDER=mock forces the offline mock; otherwise code
 * roles route to the trusted gateway (LLM_URL/LLM_API_KEY/LLM_MODEL).
 */
import { mkdir, writeFile } from "node:fs/promises";
import { listStrategies } from "./strategies/index.ts";
import { adjudicateFinding } from "./core/runner.ts";
import { runExperiment } from "./experiment/runner.ts";
import { reportBatch } from "./experiment/report.ts";
import { spotcheckBatch } from "./experiment/spotcheck.ts";
import { readBatch, findingDetail, currentDatabaseName } from "@agentic-security-review/ingestion/queries";
import { FIXTURE_REPO, fixtureSourceClient, seedFixture } from "./product/fixture.ts";
import { startWorker } from "./product/jobs.ts";
import { provenanceOf, planDisposition, executeDisposition, DEFAULT_NO_AUTO_CLOSE_FLOOR, type Severity } from "./disposition/dispatch.ts";
import { computeMetrics, compareModels } from "./experiment/metrics.ts";
import { evalBatch, gtImport, gtSheet, gtStatus } from "./experiment/gt-cli.ts";
import { installSpendGuard } from "./benchmark/spend-guard.ts";
import { owaspAb, owaspDeps, owaspEvidence, owaspMap, owaspPilot, owaspPlan, owaspPrepare, owaspReport } from "./benchmark/cli.ts";

const arg = (n: string) => { const i = process.argv.indexOf(`--${n}`); return i >= 0 ? process.argv[i + 1] : undefined; };
const flag = (n: string) => process.argv.includes(`--${n}`);
const numArg = (n: string) => { const v = arg(n); return v ? Number(v) : undefined; };

async function strategies() {
  for (const s of listStrategies()) {
    console.log(`  ${s.meta.key.padEnd(20)} ${s.meta.title.padEnd(38)} [${s.meta.badge}] decider=${s.meta.decider}${s.meta.multiModel ? " multi-model" : ""}`);
  }
}

async function run() {
  const id = arg("finding");
  if (!id) throw new Error("--finding <uuid> required");
  const key = arg("strategy") ?? "auto"; // SCA → sca-validity, else now-blind-neutral
  const sv = await adjudicateFinding(id, key, { write: flag("write") });
  if (!sv) { console.log("finding not found"); return; }
  console.log(JSON.stringify({ strategy: sv.strategy, outcome: sv.outcome, confidence: sv.confidence, escalateHuman: sv.escalateHuman, cost: sv.cost, reasoning: sv.reasoning, citations: sv.citations, error: sv.error, writeSkipped: sv.writeSkipped }, null, 2));
}

function evidenceArg(): "radius" | "method" {
  const e = arg("evidence") ?? "radius";
  if (e !== "radius" && e !== "method") throw new Error("--evidence radius|method");
  if (e === "method" && !arg("owasp-corpus")) throw new Error("--evidence method is evaluation-only: it requires --owasp-corpus (and an _eval database)");
  return e;
}

async function experiment() {
  const batch = arg("batch") ?? `batch-${Date.now()}`;
  // Paid evaluation batches (OWASP corpus, real provider) run only under a hard request-level token
  // ceiling: the spend guard reserves each request's worst case BEFORE it is sent (benchmark/spend-guard.ts).
  let guard: ReturnType<typeof installSpendGuard> | undefined;
  if (arg("owasp-corpus") && !flag("estimate") && process.env.LLM_PROVIDER !== "mock") {
    const cap = numArg("max-tokens");
    if (!cap) throw new Error("a paid --owasp-corpus batch requires --max-tokens <hard cap>");
    await mkdir("./data/benchmark/owasp", { recursive: true });
    guard = installSpendGuard({ cap, matchPrefix: process.env.LLM_URL ?? "", ledger: `./data/benchmark/owasp/spend-${batch}.jsonl` });
    console.log(`spend guard: hard cap ${cap} tokens, ledger data/benchmark/owasp/spend-${batch}.jsonl`);
  }
  const r = await runExperiment({
    batchLabel: batch,
    strategies: (arg("strategies") ?? "all").split(",").map((s) => s.trim()),
    sampleFp: numArg("sample-fp"),
    open: numArg("open"),
    diverse: numArg("diverse"),
    repositoryId: arg("repo"),
    provider: arg("provider"),
    model: arg("model"),
    secondModel: arg("second"),
    stratified: flag("stratified"),
    concurrency: numArg("concurrency"),
    gtSplit: arg("gt-split") as "tune" | "holdout" | "all" | undefined,
    ids: arg("ids")?.split(",").map((s) => s.trim()).filter(Boolean),
    estimate: flag("estimate"),
    estimateFrom: arg("estimate-from"),
    // pinned, label-free local corpus as the evidence source (OWASP Benchmark; eval DB only), and the
    // evaluation-only evidence shape (recorded on every cell as config.extra.evalEvidence)
    deps: arg("owasp-corpus") ? await owaspDeps(arg("owasp-corpus")!, evidenceArg()) : undefined,
    config: arg("owasp-corpus") ? { extra: { evalEvidence: evidenceArg() } } : undefined,
    maxTotalTokens: numArg("max-tokens"),
  });
  if (flag("estimate")) return;
  if (guard) {
    const s = guard.state;
    console.log(`spend guard: charged ${s.charged} + outstanding reservations ${s.reserved} = ${s.charged + s.reserved} of cap ${numArg("max-tokens")} · ${s.requests} requests, ${s.refused} refused, ${s.fullReservationCharges} charged at full reservation, ${s.reasoningTokens} reasoning tokens reported${s.halted ? ` · HALTED: ${s.halted}` : ""}`);
  }
  console.log(`\n= done: ${r.cells} cells (${r.findings} findings × ${r.strategies} strategies), batch "${batch}" =`);
  console.log(`  report: bun run src/cli.ts report --batch ${batch}`);
}

async function report() {
  const batch = arg("batch");
  if (!batch) throw new Error("--batch <label> required");
  const { markdown, csv } = await reportBatch(batch);
  await mkdir("./data/reports", { recursive: true });
  await writeFile(`./data/reports/${batch}.md`, markdown);
  await writeFile(`./data/reports/${batch}.csv`, csv);
  console.log(markdown);
  console.log(`\nwritten: data/reports/${batch}.md + .csv`);
}

async function spotcheck() {
  const batch = arg("batch");
  if (!batch) throw new Error("--batch <label> required");
  const md = await spotcheckBatch(batch);
  await mkdir("./data/reports", { recursive: true });
  await writeFile(`./data/reports/${batch}-spotcheck.md`, md);
  console.log(md.slice(0, 1200));
  console.log(`\nwritten: data/reports/${batch}-spotcheck.md`);
}

/**
 * Disposition write-back over a batch's verdicts (Phase 1.5). DRY-RUN by default: builds the exact
 * SSC/IQ request (incl. read-only Fortify id/revision resolution) and logs it without sending.
 * `--live` actually writes (requires SSC_TOKEN / IQ creds). One strategy's rows drive the decision.
 */
async function dispose() {
  const batch = arg("batch");
  if (!batch) throw new Error("--batch <label> required");
  const strat = arg("strategy") ?? "d5-evidence-forced";
  const minConf = numArg("min-conf") ?? 0.7;
  const floor = (arg("floor") ?? DEFAULT_NO_AUTO_CLOSE_FLOOR) as Severity; // no auto-close at/above this severity
  const dryRun = !flag("live");
  const stamp = new Date(arg("now") ?? "2026-10-13T00:00:00Z").toISOString(); // Date.now() unavailable → pass --now

  const rows = (await readBatch(batch)).filter((r) => r.strategy === strat && !r.error);
  if (!rows.length) { console.log(`no rows for strategy "${strat}" in batch "${batch}"`); return; }
  const ledger = `data/disposition/${batch}.${strat}.jsonl`;

  const counts: Record<string, number> = {};
  const samples: Record<string, string> = {};
  const writes: Record<string, number> = {}; // what actually happened on the wire (by writeKind + status)
  for (const r of rows) {
    const detail = await findingDetail(r.findingId);
    if (!detail) continue;
    const prov = provenanceOf(detail);
    const plan = planDisposition(
      { findingId: r.findingId, outcome: r.outcome as any, confidence: r.confidence ?? 0,
        escalateHuman: !!(r.signals as any)?.escalateHuman, reasoning: r.reasoning ?? "", citations: (r.citations as any[]) ?? [] },
      prov, { minConfidence: minConf, noAutoCloseFloor: floor },
    );
    const rec = await executeDisposition(plan, {
      dryRun, ledgerPath: ledger,
      sscToken: process.env.SSC_TOKEN,
      iqAuth: process.env.IQ_USERNAME ? { username: process.env.IQ_USERNAME, password: process.env.IQ_PASSWORD ?? "" } : undefined,
    });
    const key = `${plan.route}/${plan.source}`;
    counts[key] = (counts[key] ?? 0) + 1;
    if (!samples[key]) samples[key] = plan.action;
    const wkey = `${(rec as any).writeKind}:${(rec as any).status}`;
    writes[wkey] = (writes[wkey] ?? 0) + 1;
    void stamp;
  }
  console.log(`\n= disposition ${dryRun ? "(DRY-RUN)" : "(LIVE)"} — batch "${batch}", strategy "${strat}", min-conf ${minConf}, no-auto-close ≥ ${floor} =`);
  console.log(`  routes:`);
  for (const [k, n] of Object.entries(counts).sort()) console.log(`  ${String(n).padStart(4)}  ${k.padEnd(28)} e.g. ${samples[k]}`);
  console.log(`  writes (writeKind:status) — close = tagged Not-an-Issue + suppressed; tag = Analysis tag only, not suppressed:`);
  for (const [k, n] of Object.entries(writes).sort()) console.log(`  ${String(n).padStart(4)}  ${k}`);
  console.log(`\n  ledger: ${ledger}`);
}

async function metrics() {
  const batch = arg("batch") ?? "nite-qwen3";
  const m = await computeMetrics(batch);
  let cmp: unknown = null;
  const compare = arg("compare"); // e.g. "nite-qwen3:qwen3,nite-gpt-cmp:gpt-oss,nite-gemini-cmp:gemini"
  if (compare) cmp = await compareModels(compare.split(",").map((p) => { const [label, model] = p.split(":"); return { label: label!, model: model ?? label! }; }));
  const out = { ...m, comparison: cmp };
  await mkdir("./data/reports", { recursive: true });
  await writeFile(`./data/reports/${batch}.metrics.json`, JSON.stringify(out, null, 2));
  console.log(JSON.stringify(out, null, 2).slice(0, 2000));
  console.log(`\nwritten: data/reports/${batch}.metrics.json`);
}

/**
 * Labelled demo fixture for the analyst workflow (docs/analyst-workflow.md). `--assess` adds an AI
 * assessment from the OFFLINE MOCK provider (recorded as provider "mock"; refused unless
 * LLM_PROVIDER=mock) — a placeholder for the UI, never an analysis. Refuses an `_eval` database.
 */
async function demoSeed() {
  if ((await currentDatabaseName()).endsWith("_eval")) throw new Error("demo:seed refuses the evaluation database");
  const ids = await seedFixture();
  console.log(`fixture repository ${FIXTURE_REPO} (metadata.fixture=true):`);
  for (const [k, v] of Object.entries(ids)) console.log(`  ${k.padEnd(14)} ${v}`);
  if (!flag("assess")) return;
  if (process.env.LLM_PROVIDER !== "mock") throw new Error("--assess uses the offline mock only: set LLM_PROVIDER=mock");
  const mock = { provider: "mock" as const, model: "mock" };
  const roleModels = { av: mock, "av-anti": mock, ah: mock, judge: mock, triage: mock, classifier: mock };
  for (const id of [ids.sqli, ids.pathTraversal]) {
    const sv = await adjudicateFinding(id, "now-blind-neutral", { write: true, config: { roleModels }, transcriptDir: "./data/transcripts/demo" }, { source: fixtureSourceClient() });
    console.log(`  mock assessment ${id}: ${sv?.writeSkipped ? `skipped (${sv.writeSkipped})` : sv?.outcome}`);
  }
}

const cmd = process.argv[2];
try {
  if (cmd === "strategies") await strategies();
  else if (cmd === "demo:seed") await demoSeed();
  else if (cmd === "worker") {
    // standalone analysis-job worker (mock execution only); Ctrl-C stops it gracefully
    if (process.env.LLM_PROVIDER !== "mock") throw new Error("the worker runs offline mock execution only: set LLM_PROVIDER=mock");
    const w = startWorker({ pollMs: numArg("poll-ms") ?? 1000 });
    process.on("SIGINT", async () => { await w.stop(30_000); process.exit(0); });
    await w.done;
  }
  else if (cmd === "metrics") await metrics();
  else if (cmd === "run") await run();
  else if (cmd === "experiment") await experiment();
  else if (cmd === "report") await report();
  else if (cmd === "spotcheck") await spotcheck();
  else if (cmd === "dispose") await dispose();
  else if (cmd === "gt:sheet") await gtSheet({ batch: arg("batch"), disagree: arg("disagree"), random: numArg("random"), seed: arg("seed"), fpAudit: numArg("fp-audit"), ids: arg("ids"), out: arg("out") ?? "./data/review-sheet.csv" });
  else if (cmd === "gt:import") {
    const file = arg("file"), reviewer = arg("reviewer"), role = arg("role") as "primary" | "secondary" | "adjudicator" | undefined;
    if (!file || !reviewer || !role || !["primary", "secondary", "adjudicator"].includes(role)) throw new Error("--file <csv> --reviewer <name> --role primary|secondary|adjudicator required");
    await gtImport({ file, reviewer, role });
  }
  else if (cmd === "gt:status") await gtStatus();
  else if (cmd === "bench:owasp-prepare") {
    const bench = arg("bench"), commit = arg("commit"), out = arg("out");
    if (!bench || !commit || !out) throw new Error("--bench <BenchmarkJava checkout> --commit <sha> --out <corpus dir> required");
    await owaspPrepare({ bench, commit, out });
  }
  else if (cmd === "bench:owasp-map") {
    const manifest = arg("manifest"), expected = arg("expected"), repo = arg("repo");
    if (!manifest || !expected || !repo) throw new Error("--manifest <m.json> --expected <csv> --repo <name> required");
    await owaspMap({ manifest, expected, repo, scanMeta: arg("scan-meta") });
  }
  else if (cmd === "bench:owasp-pilot") await owaspPilot({ n: numArg("n") ?? 40, seed: arg("seed") ?? "owasp-pilot-v1" });
  else if (cmd === "bench:owasp-report") await owaspReport({ batch: arg("batch"), mock: flag("mock") });
  else if (cmd === "bench:owasp-evidence") {
    const manifest = arg("manifest"), ids = arg("ids-file"), mode = arg("mode") as "radius" | "method";
    if (!manifest || !ids || !["radius", "method"].includes(mode)) throw new Error("--manifest <m.json> --ids-file <f> --mode radius|method required");
    await owaspEvidence({ manifest, ids, mode });
  }
  else if (cmd === "bench:owasp-plan") await owaspPlan({ mockBatch: arg("mock-batch") ?? "owasp-pilot-v1-MOCK", strategies: (arg("strategies") ?? "b0-single,now-blind-neutral,d1-debate-av").split(","), concurrency: numArg("concurrency") ?? 3, rateIn: numArg("usd-in-per-1m"), rateOut: numArg("usd-out-per-1m") });
  else if (cmd === "bench:owasp-ab") {
    const a = arg("a"), b = arg("b"), ids = arg("ids-file");
    if (!a || !b || !ids) throw new Error("--a <batch A> --b <batch B> --ids-file <f> required");
    await owaspAb({ a, b, ids, mock: flag("mock"), prereg: arg("prereg") ?? "docs/preregistration-owasp-evidence-ab.md" });
  }
  else if (cmd === "eval") {
    const batch = arg("batch"); if (!batch) throw new Error("--batch <label> required");
    await evalBatch({ batch, split: (arg("split") as any) ?? "holdout", purpose: arg("purpose"), floor: arg("floor") as Severity | undefined });
  }
  else { console.log("usage: strategies | run --finding <id> [--strategy <key>] [--write] | experiment --strategies all [--sample-fp N] [--open N] [--model m] [--second m] | report --batch <label> | dispose --batch <label> [--strategy d5-evidence-forced] [--min-conf 0.7] [--floor medium] [--live] | gt:sheet [--batch b --disagree s1,s2] [--random N --seed s] [--fp-audit N] [--ids a,b] [--out f.csv] | gt:import --file f.csv --reviewer name --role primary|secondary|adjudicator | gt:status | eval --batch b [--split holdout|tune|all] [--purpose text] | bench:owasp-prepare|map|pilot|report (see src/benchmark/cli.ts)"); process.exit(1); }
  process.exit(0);
} catch (e) {
  console.error("error:", e instanceof Error ? e.message : e);
  process.exit(1);
}
