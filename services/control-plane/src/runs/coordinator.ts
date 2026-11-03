/**
 * The run coordinator: one periodic, idempotent sweep (safe to run in several processes — every
 * write is a guarded state transition). Each tick:
 *   · moves runs queued → running → completed / cancelled, honouring cancellation and token budgets;
 *   · on completion of an experiment / benchmark run, snapshots its metrics for the dashboard and,
 *     for a strategy benchmark, records the promotion-gate result;
 *   · applies the disposition policy to AI verdicts that have none yet (runs AND single assessments).
 */
import { and, eq, inArray, isNull, sql } from "drizzle-orm";
import { db, schema } from "@agentic-security-review/ingestion/db";
import { computeMetrics } from "@agentic-security-review/adjudicator/metrics";
import type { SecretStore } from "../secrets/store.ts";
import { applyToVerdict, pendingVerdicts } from "../disposition/service.ts";
import { recordBenchmark } from "../strategies/service.ts";
import { cancelQueuedJobs, runTotals, type Run } from "./service.ts";

const { validationRun, analysisJob, benchmarkSnapshot } = schema;

export async function snapshotBatch(run: Run): Promise<Record<string, unknown> | null> {
  if (!run.batchLabel) return null;
  const m = await computeMetrics(run.batchLabel);
  const model = String(((run.plan as { model?: { executed?: string } }).model?.executed) ?? "unknown");
  await db.insert(benchmarkSnapshot).values({
    label: run.batchLabel, model, source: "live", runId: run.id, findings: m.findings, cells: m.cells, knownFp: m.knownFpTotal,
    metrics: m.perStrategy as unknown as Record<string, unknown>[], agreement: m.agreement as Record<string, unknown>, extras: { runName: run.name, mode: run.mode },
  }).onConflictDoUpdate({ target: benchmarkSnapshot.label, set: { findings: m.findings, cells: m.cells, knownFp: m.knownFpTotal, metrics: m.perStrategy as never, agreement: m.agreement as never, capturedAt: new Date() } });
  return m as unknown as Record<string, unknown>;
}

async function finish(run: Run, status: "completed" | "cancelled" | "failed", error?: string) {
  const [done] = await db.update(validationRun).set({ status, finishedAt: new Date(), updatedAt: new Date(), ...(error ? { error } : {}) })
    .where(and(eq(validationRun.id, run.id), inArray(validationRun.status, ["queued", "running"]))).returning();
  if (!done || done.mode === "production") return;
  const metrics = await snapshotBatch(done).catch(() => null);
  if (done.mode === "benchmark") {
    const composed = Object.keys(((done.plan as { composed?: Record<string, number> }).composed) ?? {});
    for (const key of composed) {
      const per = ((metrics?.perStrategy ?? []) as Record<string, unknown>[]).find((p) => p.strategy === key) ?? null;
      await recordBenchmark(key, { runId: done.id, batchLabel: done.batchLabel!, metric: per, model: String(((done.plan as { model?: { executed?: string } }).model?.executed) ?? "") });
    }
  }
}

export async function coordinateRuns() {
  const runs = await db.select().from(validationRun).where(inArray(validationRun.status, ["queued", "running"]));
  for (const run of runs) {
    const t = await runTotals(run.id);
    const active = (t.status.queued ?? 0) + (t.status.running ?? 0);
    if (run.cancelRequestedAt) {
      await cancelQueuedJobs(run.id, run.cancelRequestedBy ?? "system", "cancelled with its run — no model call was made");
      if ((t.status.running ?? 0) === 0) await finish(run, "cancelled");
      continue;
    }
    const budget = Number((run.budget as { maxTokens?: number }).maxTokens ?? 0);
    if (budget > 0 && t.usage.tokens >= budget && (t.status.queued ?? 0) > 0) {
      await cancelQueuedJobs(run.id, "budget", `run token budget ${budget} reached — not started`);
      await db.update(validationRun).set({ error: `token budget reached (${t.usage.tokens} ≥ ${budget}); remaining findings were not started`, updatedAt: new Date() }).where(eq(validationRun.id, run.id));
      continue;
    }
    if (run.status === "queued" && ((t.status.running ?? 0) > 0 || t.done > 0)) {
      await db.update(validationRun).set({ status: "running", startedAt: new Date(), updatedAt: new Date() }).where(and(eq(validationRun.id, run.id), eq(validationRun.status, "queued")));
    }
    if (active === 0 && t.total > 0) {
      const allFailed = (t.status.succeeded ?? 0) === 0 && (t.status.failed ?? 0) + (t.status.interrupted ?? 0) > 0;
      await finish(run, allFailed ? "failed" : "completed", allFailed ? "every job failed — see the job failures" : undefined);
    } else if (t.total === 0 && Date.now() - new Date(run.createdAt).getTime() > 60_000) await finish(run, "failed", "no jobs were enqueued");
  }
}

export async function disposePending(secrets: SecretStore, limit = 50) {
  let n = 0;
  for (const id of await pendingVerdicts(limit)) {
    try { if (await applyToVerdict(id, secrets)) n++; }
    catch (e) { console.warn(`[disposition] verdict ${id}: ${e instanceof Error ? e.message : e}`); }
  }
  return n;
}

/** Long-running loop; returns a stop function. */
export function startCoordinator(secrets: SecretStore, o: { intervalMs?: number; log?: (m: string) => void } = {}) {
  let stopped = false, timer: ReturnType<typeof setTimeout> | undefined;
  const tick = async () => {
    if (stopped) return;
    try { await coordinateRuns(); await disposePending(secrets); }
    catch (e) { o.log?.(`coordinator: ${e instanceof Error ? e.message : e}`); }
    if (!stopped) timer = setTimeout(tick, o.intervalMs ?? 1500);
  };
  void tick();
  return () => { stopped = true; if (timer) clearTimeout(timer); };
}

/** Jobs that never got a run row update (defensive): none expected; exposed for tests. */
export const orphanJobs = () => db.select({ id: analysisJob.id }).from(analysisJob).where(and(sql`${analysisJob.runId} is not null`, isNull(analysisJob.startedAt), eq(analysisJob.status, "running")));
