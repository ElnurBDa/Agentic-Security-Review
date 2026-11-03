/**
 * Experiment runner — crosses a strategy set with a finding sample and runs every cell through
 * the pluggable harness, writing ONLY to strategy_result (never the production verdict table).
 * Strategy tokens may be keys, variants ("c1-tiered@gated"), aliases (S0–S4) or suites ("all",
 * "comparison"). Per-strategy config (E2 model split, E3 temperature, variant knobs) is injected here.
 * `estimate` prices a run from measured per-cell costs WITHOUT calling any model.
 */
import { sampleHumanFpFindings, sampleHumanFpStratified, openSastFindings, sampleDiverseFindings, readBatch } from "@agentic-security-review/ingestion/queries";
import { adjudicateFinding, type AdjudicateDeps } from "../core/runner.ts";
import { DEFAULT_CAPS } from "../core/models.ts";
import { getStrategy } from "../strategies/index.ts";
import { estimateCost, expandStrategies } from "./variants.ts";
import { truthTable } from "./gt-cli.ts";
import type { Role, RoleModel, StrategyConfig } from "../core/types.ts";

export interface ExperimentSpec {
  batchLabel: string;
  strategies: string[];       // keys, or ["all"]
  sampleFp?: number;
  open?: number;
  diverse?: number;           // round-robin across all categories (max source/category diversity)
  repositoryId?: string;
  provider?: string;          // trusted-gateway | gemini | mock (default: trusted-gateway, or mock if LLM_PROVIDER=mock)
  model?: string;             // default model for all roles (qwen3-14b | gpt-oss-120b | gemini-3.1-pro-preview)
  secondModel?: string;       // E2 split partner
  stratified?: boolean;       // sample one known-FP per distinct category (diverse)
  gtSplit?: "tune" | "holdout" | "all"; // run exactly the ground-truth-labelled findings of this split
  ids?: string[];             // explicit finding ids
  concurrency?: number;
  config?: Partial<StrategyConfig>;
  estimate?: boolean;         // price the run (no model calls) instead of running it
  estimateFrom?: string;      // reference batch for measured per-strategy costs
  deps?: AdjudicateDeps;      // injected evidence source (e.g. a pinned local evaluation corpus) — default: GitLab
  maxTotalTokens?: number;    // HARD spending ceiling for the batch (see runExperiment)
}

const ALL_ROLES: Role[] = ["av", "av-anti", "ah", "judge", "triage", "classifier"];

function configFor(key: string, spec: ExperimentSpec): Partial<StrategyConfig> {
  const base: Partial<StrategyConfig> = { ...(spec.config ?? {}) };
  const provider = (process.env.LLM_PROVIDER === "mock" ? "mock" : (spec.provider ?? "trusted-gateway")) as RoleModel["provider"];
  const roleModels: Partial<Record<Role, RoleModel>> = {};
  if ((spec.model || spec.provider) && provider !== "mock") for (const r of ALL_ROLES) roleModels[r] = { provider, model: spec.model };
  if (key === "e3-self-consistency") base.extra = { e3Temperature: 0.7, ...(base.extra ?? {}) };
  if (key === "e2-multimodel" && provider === "trusted-gateway") { // true multi-model only on the 2-model trusted gateway
    roleModels["ah"] = { provider, model: spec.model ?? "qwen3-14b" };
    roleModels["av-anti"] = { provider, model: spec.secondModel ?? "gpt-oss-120b" };
    roleModels["judge"] = { provider, model: spec.model ?? "qwen3-14b" };
  }
  base.roleModels = { ...roleModels, ...(base.roleModels ?? {}) };
  return base;
}

async function mapLimit<T>(items: T[], limit: number, fn: (item: T, i: number) => Promise<void>): Promise<void> {
  let i = 0;
  const workers = Array.from({ length: Math.max(1, Math.min(limit, items.length)) }, async () => {
    while (i < items.length) { const idx = i++; await fn(items[idx]!, idx); }
  });
  await Promise.all(workers);
}

export async function runExperiment(spec: ExperimentSpec, log: (s: string) => void = console.log): Promise<{ cells: number; findings: number; strategies: number; estimate?: ReturnType<typeof estimateCost>; tokensSpent?: number; refusedByCap?: number }> {
  const specs = expandStrategies(spec.strategies);
  const collected: { id: string; title: string; severity: string }[] = [];
  if (spec.gtSplit) {
    const { truth } = await truthTable();
    for (const [id, t] of truth) if (spec.gtSplit === "all" || t.split === spec.gtSplit) collected.push({ id, title: `[gt:${t.label}]`, severity: t.severity });
  }
  for (const id of spec.ids ?? []) collected.push({ id, title: id, severity: "?" });
  if (spec.sampleFp) {
    const sampler = spec.stratified ? sampleHumanFpStratified : sampleHumanFpFindings;
    collected.push(...await sampler({ limit: spec.sampleFp, repositoryId: spec.repositoryId }));
  }
  if (spec.open) collected.push(...await openSastFindings({ limit: spec.open, repositoryId: spec.repositoryId }));
  if (spec.diverse) collected.push(...await sampleDiverseFindings({ limit: spec.diverse }));
  const seen = new Set<string>();
  const findings = collected.filter((f) => (seen.has(f.id) ? false : (seen.add(f.id), true))); // dedup by id

  if (spec.estimate) {
    const measured = new Map<string, { tokens: number; ms: number }>();
    if (spec.estimateFrom) {
      const acc = new Map<string, { t: number; ms: number; n: number }>();
      for (const r of (await readBatch(spec.estimateFrom)) as any[]) {
        if (r.error) continue;
        const a = acc.get(r.strategy) ?? { t: 0, ms: 0, n: 0 };
        a.t += r.tokens ?? 0; a.ms += r.latencyMs ?? 0; a.n++; acc.set(r.strategy, a);
      }
      for (const [k, a] of acc) measured.set(k, { tokens: a.t / a.n, ms: a.ms / a.n });
    }
    const estimate = estimateCost(specs, findings.length, measured, spec.concurrency ?? 3);
    log(JSON.stringify(estimate, null, 2));
    return { cells: estimate.cells, findings: findings.length, strategies: specs.length, estimate };
  }

  const cells = findings.flatMap((f) => specs.map((k) => ({ f, k })));
  log(`batch "${spec.batchLabel}": ${findings.length} findings × ${specs.length} strategies = ${cells.length} cells (concurrency ${spec.concurrency ?? 3})`);

  // Hard ceiling: a cell starts only if tokens already spent + the worst case of every in-flight cell
  // and of this one (the per-case cap, DEFAULT_CAPS.maxTokens) still fit — the batch can never exceed it.
  // Cells refused by the cap are not run and are reported as such (never as failures).
  const cellMax = (key: string) => getStrategy(key).meta.caps?.maxTokens ?? DEFAULT_CAPS.maxTokens;
  const perCellMax = Math.max(...specs.map((k) => cellMax(k.base)));
  let done = 0, spent = 0, inFlight = 0, refused = 0;
  await mapLimit(cells, spec.concurrency ?? 3, async ({ f, k }) => {
    if (spec.maxTotalTokens !== undefined && spent + (inFlight + 1) * perCellMax > spec.maxTotalTokens) {
      refused++;
      log(`  [cap] ${k.label} ${f.id} not run — spent ${spent} + ${inFlight + 1}×${perCellMax} worst case > cap ${spec.maxTotalTokens}`);
      return;
    }
    inFlight++;
    try {
      const base = configFor(k.base, spec);
      const sv = await adjudicateFinding(f.id, k.base, { experimentId: spec.batchLabel, label: k.label, config: { ...base, extra: { ...(base.extra ?? {}), ...k.extra }, repeat: 0 } }, spec.deps);
      done++; spent += sv?.cost.tokens ?? 0;
      log(`  [${done}/${cells.length}] ${k.label.padEnd(24)} ${f.title.slice(0, 32).padEnd(32)} → ${sv?.outcome ?? "skip"}${sv?.error ? " (err)" : ""}`);
    } catch (e) {
      done++; spent += perCellMax; // usage unknown — count the worst case
      log(`  [${done}/${cells.length}] ${k.label} ${f.id} → FAILED: ${e instanceof Error ? e.message : e}`);
    } finally { inFlight--; }
  });
  if (spec.maxTotalTokens !== undefined) log(`  tokens spent ≤ ${spent} of cap ${spec.maxTotalTokens}; ${refused} cell(s) not run because of the cap`);
  return { cells: cells.length, findings: findings.length, strategies: specs.length, tokensSpent: spent, refusedByCap: refused };
}
