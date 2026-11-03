/**
 * Strategy catalog + composed strategies. Built-ins come from the registry and the strategy-graph
 * catalog; composed strategies live in strategy_def and are compiled + registered in
 * every process that executes jobs (syncComposed). Drafts may only run in experiment / benchmark
 * runs; production needs a passing benchmark on the labelled FP set AND an admin promotion.
 */
import { and, desc, eq, inArray, ne, sql } from "drizzle-orm";
import { db, schema } from "@agentic-security-review/ingestion/db";
import { BUILTIN_STRATEGIES, validateGraph, type StrategyGraph } from "@agentic-security-review/strategy-graph";
import { GRAPH_STRATEGY_PREFIX, type StrategyStatus } from "@agentic-security-review/domain";
import { getStrategy } from "@agentic-security-review/adjudicator/strategies";
import { syncComposedStrategies } from "@agentic-security-review/adjudicator/composer";
import { getSettings, type AppSettings } from "../settings/service.ts";

const { strategyDef, strategyDefVersion, benchmarkSnapshot, analysisJob } = schema;

export interface LiveMetric { n: number; avgTokens: number | null; avgMs: number | null; incPct: number | null }
/** Per-strategy metrics computed from this server's own PRODUCTION runs (not the benchmark archive).
 *  Empty until findings have actually been adjudicated — so the UI shows "not measured yet" at first. */
async function liveMetricsIndex(): Promise<Map<string, LiveMetric>> {
  const strat = sql<string>`coalesce(${analysisJob.result}->>'strategy', ${analysisJob.config}->>'strategy')`;
  const rows = await db
    .select({
      strategy: strat,
      n: sql<number>`count(*)::int`,
      avgTokens: sql<number | null>`avg(nullif((${analysisJob.usage}->>'tokens')::float, 0))`,
      avgMs: sql<number | null>`avg(extract(epoch from (${analysisJob.finishedAt} - ${analysisJob.startedAt})) * 1000)`,
      incPct: sql<number | null>`avg((${analysisJob.result}->>'runnerOutcome' = 'inconclusive')::int) * 100`,
    })
    .from(analysisJob)
    .where(sql`${analysisJob.status} = 'succeeded' and ${analysisJob.result} ? 'runnerOutcome' and (${analysisJob.result} -> 'experiment') is null and ${strat} is not null`)
    .groupBy(strat);
  const idx = new Map<string, LiveMetric>();
  for (const r of rows) {
    idx.set(String(r.strategy), {
      n: Number(r.n),
      avgTokens: r.avgTokens != null ? Math.round(Number(r.avgTokens)) : null,
      avgMs: r.avgMs != null ? Math.round(Number(r.avgMs)) : null,
      incPct: r.incPct != null ? Math.round(Number(r.incPct)) : null,
    });
  }
  return idx;
}
export type StrategyDef = typeof strategyDef.$inferSelect;
export class StrategyError extends Error { constructor(message: string, readonly status: 400 | 403 | 404 | 409 | 422, readonly detail?: unknown) { super(message); } }

const slug = (s: string) => s.toLowerCase().normalize("NFKD").replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "").slice(0, 40) || "strategy";

/** Benchmark rows for every strategy, by model, from the snapshots (archive + live). */
async function benchmarkIndex() {
  const snaps = await db.select().from(benchmarkSnapshot).orderBy(desc(benchmarkSnapshot.capturedAt));
  const idx = new Map<string, { label: string; model: string; source: string; fpAgreePct: number | null; falseAlarmPct: number | null; incPct: number | null; avgTokens: number | null; avgMs: number | null; n: number }[]>();
  for (const s of snaps) for (const m of (s.metrics ?? []) as Record<string, unknown>[]) {
    const key = String(m.strategy);
    const row = { label: s.label, model: s.model, source: s.source, fpAgreePct: (m.fpAgreePct as number | null) ?? null, falseAlarmPct: (m.falseAlarmPct as number | null) ?? null, incPct: (m.incPct as number | null) ?? null, avgTokens: (m.avgTokens as number | null) ?? null, avgMs: (m.avgMs as number | null) ?? null, n: Number(m.n ?? 0) };
    idx.set(key, [...(idx.get(key) ?? []), row]);
  }
  return idx;
}

export async function catalog() {
  const [bench, live] = await Promise.all([benchmarkIndex(), liveMetricsIndex()]);
  const builtins = BUILTIN_STRATEGIES.map((b) => {
    const meta = getStrategy(b.key).meta;
    return { kind: "builtin" as const, key: b.key, name: b.title, summary: b.summary, badge: b.badge, decider: b.decider, roles: meta.roles, findingClasses: b.findingClasses, profile: b.profile, exact: b.exact, template: b.template, caps: meta.caps ?? {}, status: "production" as StrategyStatus, benchmarks: bench.get(b.key) ?? [], live: live.get(b.key) ?? null };
  });
  const defs = await db.select().from(strategyDef).where(ne(strategyDef.status, "archived")).orderBy(desc(strategyDef.updatedAt));
  const composed = defs.map((d) => ({ ...composedView(d, bench.get(d.key) ?? []), live: live.get(d.key) ?? null }));
  return { builtins, composed };
}

export function composedView(d: StrategyDef, benchmarks: unknown[] = []) {
  const v = validateGraph(d.graph);
  return { kind: "composed" as const, key: d.key, id: d.id, name: d.name, description: d.description, status: d.status, version: d.version, graph: d.graph as unknown as StrategyGraph, basedOn: d.basedOn, benchmark: d.benchmark, promotedBy: d.promotedBy, promotedAt: d.promotedAt, createdBy: d.createdBy, createdAt: d.createdAt, updatedAt: d.updatedAt, estimate: v.estimate, valid: v.ok, benchmarks };
}

export async function getComposed(key: string): Promise<StrategyDef> {
  const [d] = await db.select().from(strategyDef).where(eq(strategyDef.key, key)).limit(1);
  if (!d) throw new StrategyError("strategy not found", 404);
  return d;
}

export async function strategyDetail(key: string) {
  const b = BUILTIN_STRATEGIES.find((x) => x.key === key);
  const bench = await benchmarkIndex();
  if (b) return (await catalog()).builtins.find((x) => x.key === key)!;
  const d = await getComposed(key);
  const versions = await db.select().from(strategyDefVersion).where(eq(strategyDefVersion.strategyId, d.id)).orderBy(desc(strategyDefVersion.version));
  return { ...composedView(d, bench.get(key) ?? []), versions };
}

function mustBeValid(graph: unknown) {
  const v = validateGraph(graph);
  if (!v.ok) throw new StrategyError("the strategy graph has errors", 422, v.issues.filter((i) => i.level === "error"));
  return v;
}

export async function createComposed(input: { name: string; description?: string; graph: unknown; basedOn?: string }, actor: string) {
  mustBeValid(input.graph);
  let key = `${GRAPH_STRATEGY_PREFIX}${slug(input.name)}`;
  const taken = new Set((await db.select({ key: strategyDef.key }).from(strategyDef).where(sql`${strategyDef.key} like ${key + "%"}`)).map((r) => r.key));
  for (let i = 2; taken.has(key); i++) key = `${GRAPH_STRATEGY_PREFIX}${slug(input.name)}-${i}`;
  const [row] = await db.insert(strategyDef).values({ key, name: input.name.trim(), description: input.description ?? null, graph: input.graph as never, basedOn: input.basedOn ?? null, createdBy: actor }).returning();
  return row!;
}

/** Edit a draft. A production strategy is immutable — duplicate it to change it (versions stay honest). */
export async function updateComposed(key: string, input: { name?: string; description?: string; graph?: unknown }, _actor: string) {
  const d = await getComposed(key);
  if (d.status === "production") throw new StrategyError("a production strategy is immutable — duplicate it to make changes", 409);
  if (d.status === "benchmarking") throw new StrategyError("the strategy is being benchmarked — wait for the run to finish", 409);
  if (input.graph !== undefined) mustBeValid(input.graph);
  const graphChanged = input.graph !== undefined && JSON.stringify(input.graph) !== JSON.stringify(d.graph);
  const [row] = await db.update(strategyDef).set({
    name: input.name?.trim() ?? d.name, description: input.description ?? d.description, graph: (input.graph ?? d.graph) as never,
    // a changed graph invalidates the previous benchmark
    benchmark: graphChanged ? null : d.benchmark, updatedAt: new Date(),
  }).where(eq(strategyDef.id, d.id)).returning();
  return row!;
}

export async function duplicateComposed(key: string, actor: string, name?: string) {
  const b = BUILTIN_STRATEGIES.find((x) => x.key === key);
  if (b) return createComposed({ name: name ?? `${b.title} (custom)`, description: `Based on the built-in ${b.key}.`, graph: b.template, basedOn: b.key }, actor);
  const d = await getComposed(key);
  return createComposed({ name: name ?? `${d.name} (copy)`, description: d.description ?? undefined, graph: d.graph, basedOn: d.key }, actor);
}

export async function markBenchmarking(key: string, runId: string) {
  const d = await getComposed(key);
  if (d.status !== "draft") throw new StrategyError(`only a draft can be benchmarked (this one is ${d.status})`, 409);
  await db.update(strategyDef).set({ status: "benchmarking", benchmark: { runId, startedAt: new Date().toISOString() }, updatedAt: new Date() }).where(eq(strategyDef.id, d.id));
  await db.insert(strategyDefVersion).values({ strategyId: d.id, version: d.version, graph: d.graph, note: `benchmark run ${runId}`, createdBy: "system" }).onConflictDoNothing();
}

/** Record a finished benchmark against the promotion gate. */
export async function recordBenchmark(key: string, result: { runId: string; batchLabel: string; metric: Record<string, unknown> | null; model: string }, gate?: AppSettings["promotion"]) {
  const g = gate ?? (await getSettings()).promotion;
  const m = result.metric;
  const fpAgree = (m?.fpAgreePct as number | null) ?? null, falseAlarm = (m?.falseAlarmPct as number | null) ?? null;
  const scored = Number(m?.knownFp ?? 0) - Number(m?.errs ?? 0);
  const reasons: string[] = [];
  if (!m) reasons.push("no successful cells");
  if (scored < g.minScored) reasons.push(`only ${scored} labelled findings scored (need ≥ ${g.minScored})`);
  if (fpAgree === null || fpAgree < g.minFpAgreePct) reasons.push(`FP-agree ${fpAgree ?? "—"}% < ${g.minFpAgreePct}%`);
  if (falseAlarm === null || falseAlarm > g.maxFalseAlarmPct) reasons.push(`false alarms ${falseAlarm ?? "—"}% > ${g.maxFalseAlarmPct}%`);
  const benchmark = { ...result, thresholds: g, passed: reasons.length === 0, reasons, at: new Date().toISOString(), caveat: "Known-FP cohort only — TP recall is not measured by this gate." };
  await db.update(strategyDef).set({ status: "draft", benchmark, updatedAt: new Date() }).where(and(eq(strategyDef.key, key), eq(strategyDef.status, "benchmarking")));
  return benchmark;
}

export async function promote(key: string, actor: string) {
  const d = await getComposed(key);
  if (d.status !== "draft") throw new StrategyError(`only a benchmarked draft can be promoted (this one is ${d.status})`, 409);
  const b = d.benchmark as { passed?: boolean; reasons?: string[] } | null;
  if (!b?.passed) throw new StrategyError(`the benchmark gate is not passed${b?.reasons?.length ? `: ${b.reasons.join("; ")}` : " — run a benchmark first"}`, 409);
  const [row] = await db.update(strategyDef).set({ status: "production", promotedBy: actor, promotedAt: new Date(), updatedAt: new Date() }).where(eq(strategyDef.id, d.id)).returning();
  await db.insert(strategyDefVersion).values({ strategyId: d.id, version: d.version, graph: d.graph, note: `promoted by ${actor}`, createdBy: actor }).onConflictDoNothing();
  return row!;
}

export async function archive(key: string) {
  const d = await getComposed(key);
  const used = await db.select({ key: schema.playbook.key }).from(schema.playbook).where(sql`${schema.playbook.rules}::text like ${`%"${key}"%`} or ${schema.playbook.fallback}::text like ${`%"${key}"%`}`);
  if (used.length) throw new StrategyError(`used by playbook(s) ${used.map((u) => u.key).join(", ")} — remove it there first`, 409);
  const [row] = await db.update(strategyDef).set({ status: "archived", updatedAt: new Date() }).where(eq(strategyDef.id, d.id)).returning();
  return row!;
}

/** Compile + register every non-archived composed strategy in THIS process. */
export async function syncComposed() {
  const defs = await db.select().from(strategyDef).where(inArray(strategyDef.status, ["draft", "benchmarking", "production"]));
  return syncComposedStrategies(defs.map((d) => ({ key: d.key, title: d.name, version: d.version, graph: d.graph as unknown as StrategyGraph })));
}
