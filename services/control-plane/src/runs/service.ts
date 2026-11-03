/**
 * Validation runs (design rule): a playbook (or one strategy) applied to a scope of hypotheses, planned
 * server-side and fanned out into analysis_job rows that the existing worker executes through the
 * frozen runner. Production runs write verdicts (guarded exactly like single assessments — human
 * decisions win); experiment / benchmark runs write ONLY strategy_result under the run's batch label.
 */
import { and, count, desc, eq, inArray, ne, notExists, sql } from "drizzle-orm";
import { db, schema } from "@agentic-security-review/ingestion/db";
import { sampleHumanFpStratified, sampleHumanFpFindings } from "@agentic-security-review/ingestion/queries";
import { BUILTIN_BY_KEY, validateGraph, type StrategyGraph } from "@agentic-security-review/strategy-graph";
import { isGraphStrategyKey, type RunMode } from "@agentic-security-review/domain";
import { getStrategy } from "@agentic-security-review/adjudicator/strategies";
import { DEFAULT_CAPS } from "@agentic-security-review/adjudicator/models";
import { capsFor } from "@agentic-security-review/adjudicator/composer";
import type { ControlPlaneConfig } from "../config.ts";
import { resolveExecution, resolveExecutionMeta, roleModelsFor, type ExecutionModel } from "../models.ts";
import { getPlaybook, specOf } from "../playbooks/service.ts";
import { resolveRoute, type PlaybookSpec, type ResolvedRoute } from "../playbooks/resolve.ts";
import { matchingIds, type HypothesisFilter } from "../hypotheses/queries.ts";

const { finding, repository, observation, tool, verdict, analysisJob, validationRun, strategyDef } = schema;
export type Run = typeof validationRun.$inferSelect;
export class RunError extends Error { constructor(message: string, readonly status: 400 | 403 | 404 | 409 | 422) { super(message); } }

export const MAX_RUN_FINDINGS = 5000;

export interface RunRequest {
  name?: string;
  mode: RunMode;
  scope: { findingIds?: string[]; filter?: Omit<HypothesisFilter, "repositoryIds">; includeDecided?: boolean; description?: string; benchmarkSize?: number };
  route: { playbookKey?: string; strategy?: string; model?: string };
  budget?: { maxTokens?: number };
  runConfig?: { rounds?: number; panelK?: number; samples?: number };
}

interface Candidate { id: string; repositoryId: string; repository: string; findingClass: string; severity: string; category: string | null; tools: string[]; decided: boolean; active: boolean }

async function candidates(ids: string[]): Promise<Candidate[]> {
  const out: Candidate[] = [];
  for (let i = 0; i < ids.length; i += 1000) {
    const chunk = ids.slice(i, i + 1000);
    const rows = await db.select({
      id: finding.id, repositoryId: finding.repositoryId, repository: repository.pathWithNamespace, findingClass: finding.findingClass,
      severity: finding.normalizedSeverity, category: finding.category,
      tools: sql<string[]>`coalesce((select array_agg(distinct t.key) from ${observation} o join ${tool} t on t.id = o.tool_id where o.finding_id = ${finding.id}), '{}')`,
      decided: sql<boolean>`exists (select 1 from ${verdict} v where v.finding_id = ${finding.id} and v.decided_by = 'human' and v.superseded = false)`,
      active: sql<boolean>`exists (select 1 from ${analysisJob} j where j.finding_id = ${finding.id} and j.status in ('queued','running'))`,
    }).from(finding).innerJoin(repository, eq(repository.id, finding.repositoryId)).where(inArray(finding.id, chunk));
    out.push(...rows.map((r) => ({ ...r, tools: (r.tools ?? []) as string[], decided: !!r.decided, active: !!r.active })));
  }
  return out;
}

/** Composed strategies: production ones run anywhere; drafts only in experiment / benchmark runs. */
async function checkStrategy(key: string, mode: RunMode): Promise<{ graph?: StrategyGraph; version?: number }> {
  if (BUILTIN_BY_KEY[key]) return {};
  if (!isGraphStrategyKey(key)) throw new RunError(`unknown strategy "${key}"`, 400);
  const [d] = await db.select().from(strategyDef).where(eq(strategyDef.key, key)).limit(1);
  if (!d) throw new RunError(`unknown strategy "${key}"`, 400);
  if (d.status === "archived") throw new RunError(`strategy "${d.name}" is archived`, 409);
  if (mode === "production" && d.status !== "production") throw new RunError(`strategy "${d.name}" is ${d.status} — only promoted strategies may write production verdicts (benchmark it, then ask an admin to promote it)`, 409);
  return { graph: d.graph as unknown as StrategyGraph, version: d.version };
}

function profileOf(key: string, graph?: StrategyGraph) {
  const b = BUILTIN_BY_KEY[key];
  if (b) return { calls: b.profile.calls.typical, tokens: b.profile.avgTokens, ms: b.profile.avgMs, maxCalls: b.profile.calls.max };
  const est = graph ? validateGraph(graph).estimate : null;
  return { calls: est?.calls.typical ?? 0, tokens: est?.tokens.typical ?? 0, ms: est?.ms.typical ?? 0, maxCalls: est?.calls.max ?? 0 };
}

export interface Plan {
  route: { playbookKey: string | null; playbookName: string | null; spec: PlaybookSpec | null; strategy: string | null };
  model: ExecutionModel;
  findings: number;
  byStrategy: { strategy: string; count: number; calls: number; tokens: number; ms: number; ruleLabels: string[] }[];
  estimate: { calls: number; tokens: number; serialMs: number; wallMs: number; workers: number };
  skipped: { decided: number; activeJob: number; outOfScope: number; overCap: number };
  composed: Record<string, number>;
}

/** Resolve scope + routing + cost without writing anything (the "review" step of the wizard). */
export async function planRun(req: RunRequest, scope: string[] | "all", cfg: ControlPlaneConfig): Promise<{ plan: Plan; assignments: { c: Candidate; r: ResolvedRoute }[] }> {
  // 1 · scope → finding ids (always intersected with the caller's repositories)
  let ids: string[];
  if (req.mode === "benchmark") {
    const n = Math.min(Math.max(req.scope.benchmarkSize ?? 60, 5), 500);
    const strat = await sampleHumanFpStratified({ limit: n });
    const more = strat.length < n ? await sampleHumanFpFindings({ limit: n }) : [];
    ids = [...new Set([...strat, ...more].map((r) => r.id))].slice(0, n);
  } else if (req.scope.findingIds?.length) {
    ids = [...new Set(req.scope.findingIds)];
  } else if (req.scope.filter) {
    ids = await matchingIds({ ...req.scope.filter, repositoryIds: scope }, MAX_RUN_FINDINGS + 1);
  } else throw new RunError("a run needs findingIds or a filter", 400);
  let all = await candidates(ids);
  const outOfScope = scope === "all" ? 0 : all.filter((c) => !scope.includes(c.repositoryId)).length;
  if (scope !== "all") all = all.filter((c) => scope.includes(c.repositoryId));
  const skipped = { decided: 0, activeJob: 0, outOfScope, overCap: 0 };
  let eligible = all.filter((c) => {
    if (c.active) { skipped.activeJob++; return false; }
    if (req.mode === "production" && c.decided && !req.scope.includeDecided) { skipped.decided++; return false; }
    return true;
  });
  if (eligible.length > MAX_RUN_FINDINGS) { skipped.overCap = eligible.length - MAX_RUN_FINDINGS; eligible = eligible.slice(0, MAX_RUN_FINDINGS); }

  // 2 · routing
  let spec: PlaybookSpec | null = null, pbKey: string | null = null, pbName: string | null = null;
  if (req.route.strategy) spec = { rules: [], fallback: { strategy: req.route.strategy, model: req.route.model } };
  else { const pb = await getPlaybook(req.route.playbookKey); spec = specOf(pb); pbKey = pb.key; pbName = pb.name; }
  const assignments = eligible.map((c) => ({ c, r: resolveRoute(spec!, { findingClass: c.findingClass, severity: c.severity, category: c.category, tools: c.tools, repository: c.repository }) }));
  if (req.route.model) for (const a of assignments) a.r.model = req.route.model;

  // 3 · strategies must be runnable in this mode; cost per strategy
  const groups = new Map<string, { count: number; labels: Set<string> }>();
  for (const a of assignments) {
    const g = groups.get(a.r.strategy) ?? { count: 0, labels: new Set<string>() };
    g.count++; g.labels.add(a.r.label); groups.set(a.r.strategy, g);
  }
  const composed: Record<string, number> = {};
  const byStrategy: Plan["byStrategy"] = [];
  for (const [key, g] of groups) {
    const s = await checkStrategy(key, req.mode);
    if (s.version) composed[key] = s.version;
    const p = profileOf(key, s.graph);
    byStrategy.push({ strategy: key, count: g.count, calls: p.calls * g.count, tokens: p.tokens * g.count, ms: p.ms * g.count, ruleLabels: [...g.labels] });
  }
  byStrategy.sort((a, b) => b.count - a.count);
  const model = await resolveExecutionMeta(assignments[0]?.r.model ?? spec.fallback.model, cfg);
  const serialMs = byStrategy.reduce((a, s) => a + s.ms, 0);
  const workers = Math.max(1, cfg.workers.analysis);
  return {
    plan: {
      route: { playbookKey: pbKey, playbookName: pbName, spec, strategy: req.route.strategy ?? null },
      model, findings: assignments.length, byStrategy,
      estimate: { calls: Math.round(byStrategy.reduce((a, s) => a + s.calls, 0)), tokens: byStrategy.reduce((a, s) => a + s.tokens, 0), serialMs, wallMs: Math.round(serialMs / workers), workers },
      skipped, composed,
    },
    assignments,
  };
}

const slug = (s: string) => s.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "").slice(0, 32) || "run";

/** Persist the run and enqueue one job per finding (bulk, idempotent per finding). */
export async function createRun(req: RunRequest, scope: string[] | "all", cfg: ControlPlaneConfig, actor: string): Promise<{ run: Run; plan: Plan; enqueued: number }> {
  const { plan, assignments } = await planRun(req, scope, cfg);
  if (!assignments.length) throw new RunError("nothing to validate in this scope (everything is decided, already running, or outside your repositories)", 422);
  const name = req.name?.trim() || `${req.mode === "production" ? "Validation" : req.mode === "benchmark" ? "Benchmark" : "Experiment"} · ${plan.route.playbookName ?? plan.route.strategy} · ${plan.findings} findings`;
  // run + jobs commit together: the coordinator must never observe a run without its jobs
  return db.transaction(async (tx) => {
  const [run] = await tx.insert(validationRun).values({
    name, mode: req.mode, status: "queued", requestedBy: actor,
    scope: { ...req.scope, findingIds: req.scope.findingIds?.length ? `${req.scope.findingIds.length} explicit ids` : undefined } as Record<string, unknown>,
    plan: plan as unknown as Record<string, unknown>, budget: (req.budget ?? {}) as Record<string, unknown>,
  }).returning();
  const batchLabel = req.mode === "production" ? null : `run-${run!.id.slice(0, 8)}-${slug(name)}`;
  if (batchLabel) await tx.update(validationRun).set({ batchLabel }).where(eq(validationRun.id, run!.id));
  const runConfig = { rounds: req.runConfig?.rounds, panelK: req.runConfig?.panelK, samples: req.runConfig?.samples, extra: {} as Record<string, unknown> };
  let enqueued = 0;
  // Resolve each distinct model once (custom models decrypt their connection key here).
  const resolved = new Map<string, Awaited<ReturnType<typeof resolveExecution>>>();
  for (const key of new Set(assignments.map((a) => a.r.model ?? ""))) resolved.set(key, await resolveExecution(key || undefined, cfg, cfg.secrets));
  const rows = assignments.map(({ c, r }) => {
    const { em, conn } = resolved.get(r.model ?? "")!;
    const strat = getStrategySafe(r.strategy);
    const caps = { ...DEFAULT_CAPS, ...(strat?.meta.caps ?? (plan.composed[r.strategy] ? capsFor(profileOf(r.strategy).maxCalls) : {})) };
    const extra = r.strategy === "e3-self-consistency" || isGraphStrategyKey(r.strategy) ? { e3Temperature: 0.7 } : {};
    return {
      findingId: c.id, repositoryId: c.repositoryId, requestedBy: `run:${run!.id}`, idempotencyKey: `run:${run!.id}:${c.id}`, runId: run!.id,
      target: { repository: c.repository, findingClass: c.findingClass, severity: c.severity, route: { ruleId: r.ruleId, label: r.label }, requestedBy: actor, requestedAt: new Date().toISOString() },
      config: {
        strategy: r.strategy, strategyVersion: plan.composed[r.strategy] ?? null, provider: em.provider, model: em.executed, requestedModel: em.requested,
        substituted: em.substituted, substitutionReason: em.reason, roleModels: roleModelsFor(r.strategy, em, { conn }), mode: req.mode, batchLabel,
        runConfig: { ...Object.fromEntries(Object.entries(runConfig).filter(([, v]) => v !== undefined)), extra },
      },
      limits: { perCaseCaps: caps, enforcedBy: "adjudicator runner (frozen) — per case", maxAttempts: 2, leaseMs: 30_000, runBudget: req.budget ?? null },
      maxAttempts: 2,
    };
  });
  for (let i = 0; i < rows.length; i += 500) {
    const ins = await tx.insert(analysisJob).values(rows.slice(i, i + 500) as never).onConflictDoNothing().returning({ id: analysisJob.id });
    enqueued += ins.length;
  }
  if (!enqueued) throw new RunError("every finding in this scope already has an active job", 409);
  return { run: { ...run!, batchLabel }, plan, enqueued };
  });
}

/** Launch a fresh run over the EXACT findings an earlier run processed, with the same mode, routing
 *  (playbook or strategy + model), budget and run config. A faithful re-scan → a new row. */
export async function rerunRun(originalId: string, scope: string[] | "all", cfg: ControlPlaneConfig, actor: string): Promise<{ run: Run; plan: Plan; enqueued: number }> {
  const orig = await getRun(originalId);
  const jobs = await db.select({ fid: analysisJob.findingId, config: analysisJob.config }).from(analysisJob).where(eq(analysisJob.runId, originalId));
  const findingIds = [...new Set(jobs.map((j) => j.fid))];
  if (!findingIds.length) throw new RunError("this run has no findings to re-run", 422);
  if (findingIds.length > MAX_RUN_FINDINGS) throw new RunError(`this run has ${findingIds.length} findings, over the ${MAX_RUN_FINDINGS} re-run limit`, 422);
  const plan = (orig.plan ?? {}) as { route?: { playbookKey?: string | null; strategy?: string | null }; model?: { requested?: string } };
  const rc = (jobs[0]?.config as { runConfig?: { rounds?: number; panelK?: number; samples?: number } } | undefined)?.runConfig;
  // strategy run → re-pin the strategy + model; playbook run → re-use the playbook (its rules decide models)
  const route: RunRequest["route"] = plan.route?.strategy
    ? { strategy: plan.route.strategy, model: plan.model?.requested }
    : { playbookKey: plan.route?.playbookKey ?? undefined };
  const budget = orig.budget && Object.keys(orig.budget as object).length ? (orig.budget as { maxTokens?: number }) : undefined;
  const req: RunRequest = {
    name: orig.name,
    mode: orig.mode as RunMode,
    scope: { findingIds, includeDecided: true },
    route,
    budget,
    runConfig: rc ? { rounds: rc.rounds, panelK: rc.panelK, samples: rc.samples } : undefined,
  };
  return createRun(req, scope, cfg, actor);
}

function getStrategySafe(key: string) { try { return getStrategy(key); } catch { return null; } }

// ─── reads ─────────────────────────────────────────────────────────────────────

export async function runTotals(runId: string) {
  const byStatus = await db.select({ status: analysisJob.status, n: count() }).from(analysisJob).where(eq(analysisJob.runId, runId)).groupBy(analysisJob.status);
  const byOutcome = await db.select({ outcome: sql<string>`coalesce(${analysisJob.result}->>'outcome', 'none')`, strategy: sql<string>`${analysisJob.config}->>'strategy'`, n: count() })
    .from(analysisJob).where(and(eq(analysisJob.runId, runId), eq(analysisJob.status, "succeeded")))
    .groupBy(sql`coalesce(${analysisJob.result}->>'outcome', 'none')`, sql`${analysisJob.config}->>'strategy'`);
  const [usage] = await db.select({
    tokens: sql<number>`coalesce(sum((${analysisJob.usage}->>'tokens')::numeric), 0)::bigint`,
    calls: sql<number>`coalesce(sum((${analysisJob.usage}->>'calls')::numeric), 0)::int`,
    avgMs: sql<number>`coalesce(avg((${analysisJob.usage}->>'ms')::numeric), 0)::int`,
    escalated: sql<number>`count(*) filter (where (${analysisJob.result}->>'escalateHuman')::boolean)::int`,
    skippedWrites: sql<number>`count(*) filter (where ${analysisJob.result} ? 'writeSkipped')::int`,
  }).from(analysisJob).where(eq(analysisJob.runId, runId));
  const status: Record<string, number> = {};
  for (const r of byStatus) status[r.status] = Number(r.n);
  const outcomes: Record<string, number> = {};
  const strategies: Record<string, Record<string, number>> = {};
  for (const r of byOutcome) {
    outcomes[r.outcome] = (outcomes[r.outcome] ?? 0) + Number(r.n);
    (strategies[r.strategy] ??= {})[r.outcome] = Number(r.n);
  }
  const total = Object.values(status).reduce((a, b) => a + b, 0);
  const done = (status.succeeded ?? 0) + (status.failed ?? 0) + (status.cancelled ?? 0) + (status.interrupted ?? 0);
  return { total, done, status, outcomes, strategies, usage: { tokens: Number(usage?.tokens ?? 0), calls: Number(usage?.calls ?? 0), avgMs: Number(usage?.avgMs ?? 0) }, escalated: Number(usage?.escalated ?? 0), skippedWrites: Number(usage?.skippedWrites ?? 0) };
}

/** Runs visible to the caller: a run is visible when it touches at least one of their repositories. */
export async function listRuns(scope: string[] | "all", o: { status?: string; limit?: number } = {}) {
  const conds = [];
  if (o.status) conds.push(eq(validationRun.status, o.status as never));
  if (scope !== "all") {
    if (!scope.length) return [];
    conds.push(sql`exists (select 1 from ${analysisJob} j where j.run_id = ${validationRun.id} and j.repository_id in ${scope})`);
  }
  const runs = await db.select().from(validationRun).where(conds.length ? and(...conds) : undefined).orderBy(desc(validationRun.createdAt)).limit(Math.min(o.limit ?? 50, 200));
  return Promise.all(runs.map(async (r) => ({ ...r, totals: await runTotals(r.id) })));
}

export async function getRun(id: string): Promise<Run> {
  const [r] = await db.select().from(validationRun).where(eq(validationRun.id, id)).limit(1);
  if (!r) throw new RunError("run not found", 404);
  return r;
}

/** Permanently delete a run and everything it produced: its jobs, the AI verdicts those jobs wrote
 *  (current or superseded — never a human decision), and the dispositions recorded for the run. */
export async function deleteRun(runId: string): Promise<void> {
  await db.transaction(async (tx) => {
    const jobs = await tx.select({ id: analysisJob.id, vid: analysisJob.resultVerdictId }).from(analysisJob).where(eq(analysisJob.runId, runId));
    const jobIds = jobs.map((j) => j.id);
    const vids = jobs.map((j) => j.vid).filter((v): v is string => !!v);
    await tx.delete(schema.dispositionAction).where(eq(schema.dispositionAction.runId, runId));
    if (vids.length) await tx.delete(schema.dispositionAction).where(inArray(schema.dispositionAction.verdictId, vids));
    if (vids.length) await tx.delete(verdict).where(and(ne(verdict.decidedBy, "human"), inArray(verdict.id, vids)));
    if (jobIds.length) await tx.delete(verdict).where(and(ne(verdict.decidedBy, "human"), inArray(sql`(${verdict.provenance}->>'jobId')`, jobIds)));
    await tx.delete(analysisJob).where(eq(analysisJob.runId, runId));
    await tx.delete(validationRun).where(eq(validationRun.id, runId));
  });
}

export async function runVisible(runId: string, scope: string[] | "all") {
  if (scope === "all") return true;
  if (!scope.length) return false;
  const [hit] = await db.select({ one: analysisJob.id }).from(analysisJob).where(and(eq(analysisJob.runId, runId), inArray(analysisJob.repositoryId, scope))).limit(1);
  return !!hit;
}

export async function runJobs(runId: string, scope: string[] | "all", o: { status?: string; offset?: number; limit?: number }) {
  const conds = [eq(analysisJob.runId, runId)];
  if (scope !== "all") conds.push(inArray(analysisJob.repositoryId, scope.length ? scope : ["00000000-0000-0000-0000-000000000000"]));
  if (o.status) conds.push(eq(analysisJob.status, o.status as never));
  const rows = await db.select({
    id: analysisJob.id, findingId: analysisJob.findingId, status: analysisJob.status, stage: analysisJob.stage, config: analysisJob.config,
    result: analysisJob.result, usage: analysisJob.usage, failure: analysisJob.failure, startedAt: analysisJob.startedAt, finishedAt: analysisJob.finishedAt,
    resultVerdictId: analysisJob.resultVerdictId, title: finding.title, severity: finding.normalizedSeverity, findingClass: finding.findingClass,
    category: finding.category, file: sql<string | null>`${finding.primaryLocation}->>'file'`, repository: repository.pathWithNamespace,
  }).from(analysisJob).innerJoin(finding, eq(finding.id, analysisJob.findingId)).innerJoin(repository, eq(repository.id, analysisJob.repositoryId))
    .where(and(...conds)).orderBy(sql`case ${analysisJob.status} when 'running' then 0 when 'queued' then 2 else 1 end`, desc(analysisJob.finishedAt), analysisJob.createdAt)
    .limit(Math.min(o.limit ?? 100, 500)).offset(o.offset ?? 0);
  const [{ n }] = (await db.select({ n: count() }).from(analysisJob).where(and(...conds))) as [{ n: number }];
  // never expose worker-local paths (same rule as the analyst API's jobView)
  return {
    items: rows.map(({ config, result, ...r }) => {
      const { transcriptRef, ...rest } = (result ?? {}) as Record<string, unknown>;
      return { ...r, result: { ...rest, transcriptStored: typeof transcriptRef === "string" }, strategy: (config as { strategy?: string }).strategy ?? null, model: (config as { model?: string }).model ?? null };
    }),
    total: Number(n),
  };
}

/** Ask the coordinator to cancel: queued jobs stop at once, running ones at their next boundary. */
export async function requestRunCancel(runId: string, actor: string) {
  const r = await getRun(runId);
  if (["completed", "cancelled", "failed"].includes(r.status)) throw new RunError(`run is ${r.status}`, 409);
  await db.update(validationRun).set({ cancelRequestedAt: new Date(), cancelRequestedBy: actor, updatedAt: new Date() }).where(eq(validationRun.id, runId));
  await cancelQueuedJobs(runId, actor, "cancelled with its run — no model call was made");
  await db.update(analysisJob).set({ cancelRequestedAt: sql`now()`, cancelRequestedBy: actor, updatedAt: sql`now()` })
    .where(and(eq(analysisJob.runId, runId), eq(analysisJob.status, "running"), sql`${analysisJob.cancelRequestedAt} is null`));
}

export async function cancelQueuedJobs(runId: string, actor: string, message: string) {
  return db.update(analysisJob).set({
    status: "cancelled", stage: "done", cancelRequestedAt: sql`now()`, cancelRequestedBy: actor, finishedAt: sql`now()`, updatedAt: sql`now()`,
    failure: { kind: "cancelled", executionStopped: true, message },
  }).where(and(eq(analysisJob.runId, runId), eq(analysisJob.status, "queued"))).returning({ id: analysisJob.id });
}

/** Re-queue the failed / interrupted cells of a run as new jobs (fresh idempotency keys). */
export async function retryFailed(runId: string, actor: string) {
  const r = await getRun(runId);
  const failed = await db.select().from(analysisJob).where(and(eq(analysisJob.runId, runId), inArray(analysisJob.status, ["failed", "interrupted"]),
    notExists(db.select({ one: sql`1` }).from(sql`analysis_job j2`).where(sql`j2.finding_id = ${analysisJob.findingId} and j2.status in ('queued','running')`))));
  const retryable = failed.filter((j) => j.status === "interrupted" || (j.failure as { retryable?: boolean } | null)?.retryable !== false);
  if (!retryable.length) throw new RunError("no retryable failed jobs in this run", 409);
  const attempt = Date.now().toString(36);
  const ins = await db.insert(analysisJob).values(retryable.map((j) => ({
    findingId: j.findingId, repositoryId: j.repositoryId, requestedBy: `run:${runId}`, idempotencyKey: `run:${runId}:${j.findingId}:retry-${attempt}`, runId,
    retryOf: j.id, target: { ...j.target, retriedBy: actor }, config: j.config, limits: j.limits, maxAttempts: j.maxAttempts,
  }))).onConflictDoNothing().returning({ id: analysisJob.id });
  await db.update(validationRun).set({ status: "running", finishedAt: null, updatedAt: new Date() }).where(eq(validationRun.id, r.id));
  return ins.length;
}

/** Outcome diff of two runs on the findings they share. */
export async function compareRuns(a: string, b: string, scope: string[] | "all") {
  const pick = (runId: string) => db.select({ findingId: analysisJob.findingId, outcome: sql<string>`${analysisJob.result}->>'outcome'`, strategy: sql<string>`${analysisJob.config}->>'strategy'`, repositoryId: analysisJob.repositoryId, title: finding.title, severity: finding.normalizedSeverity })
    .from(analysisJob).innerJoin(finding, eq(finding.id, analysisJob.findingId)).where(and(eq(analysisJob.runId, runId), eq(analysisJob.status, "succeeded")));
  const [ra, rb] = await Promise.all([pick(a), pick(b)]);
  const visible = (x: { repositoryId: string }) => scope === "all" || scope.includes(x.repositoryId);
  const mb = new Map(rb.filter(visible).map((r) => [r.findingId, r]));
  const shared = ra.filter(visible).filter((r) => mb.has(r.findingId)).map((r) => ({ findingId: r.findingId, title: r.title, severity: r.severity, a: { outcome: r.outcome, strategy: r.strategy }, b: { outcome: mb.get(r.findingId)!.outcome, strategy: mb.get(r.findingId)!.strategy } }));
  const matrix: Record<string, Record<string, number>> = {};
  for (const s of shared) { (matrix[s.a.outcome ?? "none"] ??= {})[s.b.outcome ?? "none"] = (matrix[s.a.outcome ?? "none"]![s.b.outcome ?? "none"] ?? 0) + 1; }
  const agree = shared.filter((s) => s.a.outcome === s.b.outcome).length;
  return { shared: shared.length, agreement: shared.length ? +(agree / shared.length).toFixed(3) : null, matrix, disagreements: shared.filter((s) => s.a.outcome !== s.b.outcome).slice(0, 200) };
}
