/**
 * Analysis jobs — durable state for AI-assessment requests (docs/analyst-workflow.md#analysis-jobs).
 *
 * Guarantees, all enforced in the database:
 *  · duplicate protection: one job per (requester, idempotency key) — a repeated HTTP submission gets
 *    the same job; at most one ACTIVE (queued/running) job per finding (partial unique index). A
 *    deliberate rerun after completion uses a new key and creates a new job.
 *  · claims are atomic (`FOR UPDATE SKIP LOCKED`); each claim increments `attempt`, the fencing token.
 *    Heartbeats and finalization only apply WHERE id, attempt, lease_owner and status still match, so
 *    a worker whose lease expired cannot touch a newer attempt.
 *  · the AI verdict is inserted in the same transaction that finalizes the job — never by a failed,
 *    cancelled or stale attempt — and only if no current human verdict exists (otherwise
 *    `result.writeSkipped`), the same rule as `writeVerdict`.
 *  · expired leases: mock execution (no billable calls, no side effect before finalize) is re-queued
 *    up to `max_attempts`; any other provider becomes `interrupted` — never retried automatically,
 *    because a model request may have been sent and paid for.
 *  · cancellation: a queued job is cancelled at once; for a running job the request is persisted and
 *    honoured at the worker's execution boundaries — "requested" and "stopped" are recorded separately.
 */
import { and, desc, eq, inArray, lt, sql } from "drizzle-orm";
import { db } from "./index.ts";
import { analysisJob, verdict } from "./schema.ts";
import type { VerdictInsert } from "./queries.ts";

export type Job = typeof analysisJob.$inferSelect;
export const MAX_MANUAL_RETRIES = 3;
export const MAX_ACTIVE_PER_ACTOR = 5;

export class JobError extends Error {
  constructor(message: string, readonly status: 400 | 404 | 409 | 429) { super(message); }
}

/** What the API returns: no worker-local paths (transcripts stay server-side). */
export function jobView(j: Job) {
  const { transcriptRef: _t, ...result } = (j.result ?? {}) as Record<string, unknown>;
  return {
    id: j.id, findingId: j.findingId, repositoryId: j.repositoryId, requestedBy: j.requestedBy, retryOf: j.retryOf,
    status: j.status, stage: j.stage, target: j.target, config: j.config, limits: j.limits,
    attempt: j.attempt, maxAttempts: j.maxAttempts, leaseExpiresAt: j.leaseExpiresAt, heartbeatAt: j.heartbeatAt,
    progress: j.progress, usage: j.usage, evidence: j.evidence, result, resultVerdictId: j.resultVerdictId,
    failure: j.failure, cancelRequestedAt: j.cancelRequestedAt, cancelRequestedBy: j.cancelRequestedBy,
    createdAt: j.createdAt, startedAt: j.startedAt, finishedAt: j.finishedAt,
  };
}

const byKey = (actor: string, key: string) =>
  db.select().from(analysisJob).where(and(eq(analysisJob.requestedBy, actor), eq(analysisJob.idempotencyKey, key))).limit(1);
const activeFor = (findingId: string) =>
  db.select().from(analysisJob).where(and(eq(analysisJob.findingId, findingId), inArray(analysisJob.status, ["queued", "running"]))).limit(1);

export interface NewJob {
  findingId: string; repositoryId: string; actor: string; idempotencyKey: string;
  target: Record<string, unknown>; config: Record<string, unknown>; limits: Record<string, unknown>;
  maxAttempts?: number; retryOf?: string;
}

/** Create a job unless this submission was already made or the finding already has an active job. */
export async function createJob(n: NewJob): Promise<{ job: Job; created: boolean; reason?: "duplicate_submission" | "active_job" }> {
  if (!/^[\w.:-]{8,128}$/.test(n.idempotencyKey)) throw new JobError("Idempotency-Key must be 8–128 characters [A-Za-z0-9_.:-]", 400);
  const lookup = async () => {
    const [dup] = await byKey(n.actor, n.idempotencyKey);
    if (dup) return { job: dup, created: false, reason: "duplicate_submission" as const };
    const [act] = await activeFor(n.findingId);
    if (act) return { job: act, created: false, reason: "active_job" as const };
    return null;
  };
  const prior = await lookup();
  if (prior) return prior;
  const [mine] = await db.select({ n: sql<number>`count(*)::int` }).from(analysisJob)
    .where(and(eq(analysisJob.requestedBy, n.actor), inArray(analysisJob.status, ["queued", "running"])));
  if (Number(mine?.n ?? 0) >= MAX_ACTIVE_PER_ACTOR) throw new JobError(`at most ${MAX_ACTIVE_PER_ACTOR} active analysis jobs per analyst`, 429);
  const [row] = await db.insert(analysisJob).values({
    findingId: n.findingId, repositoryId: n.repositoryId, requestedBy: n.actor, idempotencyKey: n.idempotencyKey,
    target: n.target, config: n.config, limits: n.limits, maxAttempts: n.maxAttempts ?? 2, retryOf: n.retryOf ?? null,
  }).onConflictDoNothing().returning();
  if (row) return { job: row, created: true };
  // lost a race against an identical / concurrent submission — return what won
  const raced = await lookup();
  if (raced) return raced;
  throw new JobError("could not create the job (conflict) — retry", 409);
}

export async function getJob(id: string): Promise<Job | null> {
  const [j] = await db.select().from(analysisJob).where(eq(analysisJob.id, id)).limit(1);
  return j ?? null;
}

export async function listJobs(o: { repositoryIds: string[] | "all"; findingId?: string; status?: Job["status"]; limit?: number }) {
  if (Array.isArray(o.repositoryIds) && !o.repositoryIds.length) return [];
  const conds = [];
  if (Array.isArray(o.repositoryIds)) conds.push(inArray(analysisJob.repositoryId, o.repositoryIds));
  if (o.findingId) conds.push(eq(analysisJob.findingId, o.findingId));
  if (o.status) conds.push(eq(analysisJob.status, o.status));
  return db.select().from(analysisJob).where(conds.length ? and(...conds) : undefined)
    .orderBy(desc(analysisJob.createdAt)).limit(Math.min(o.limit ?? 20, 100));
}

/** Queued → cancelled now. Running → the request is persisted; the worker honours it at its next
 *  execution boundary (and records whether execution actually stopped). Terminal → 409. */
export async function requestCancel(id: string, actor: string): Promise<{ job: Job; effect: "cancelled" | "requested" | "already_requested" }> {
  return db.transaction(async (tx) => {
    const [j] = await tx.select().from(analysisJob).where(eq(analysisJob.id, id)).for("update");
    if (!j) throw new JobError("job not found", 404);
    if (j.status === "queued") {
      const [u] = await tx.update(analysisJob).set({
        status: "cancelled", stage: "done", cancelRequestedAt: sql`now()`, cancelRequestedBy: actor, finishedAt: sql`now()`, updatedAt: sql`now()`,
        failure: { kind: "cancelled", executionStopped: true, message: "cancelled before execution started — no model call was made" },
      }).where(eq(analysisJob.id, id)).returning();
      return { job: u!, effect: "cancelled" as const };
    }
    if (j.status === "running") {
      if (j.cancelRequestedAt) return { job: j, effect: "already_requested" as const };
      const [u] = await tx.update(analysisJob).set({ cancelRequestedAt: sql`now()`, cancelRequestedBy: actor, updatedAt: sql`now()` })
        .where(eq(analysisJob.id, id)).returning();
      return { job: u!, effect: "requested" as const };
    }
    throw new JobError(`job is ${j.status} — nothing to cancel`, 409);
  });
}

/** Manual retry of an interrupted job, or a failed one whose failure is retryable: a NEW job linked
 *  by `retry_of` (history stays immutable), bounded to MAX_MANUAL_RETRIES per chain. */
export async function retryJob(id: string, actor: string, idempotencyKey: string) {
  const j = await getJob(id);
  if (!j) throw new JobError("job not found", 404);
  const retryable = j.status === "interrupted" || (j.status === "failed" && (j.failure as { retryable?: boolean } | null)?.retryable !== false);
  if (!retryable) throw new JobError(`a ${j.status} job${j.status === "failed" ? " with a non-retryable failure" : ""} cannot be retried — request a new assessment instead`, 409);
  let depth = 0;
  for (let cur: Job | null = j; cur?.retryOf; cur = await getJob(cur.retryOf)) if (++depth >= MAX_MANUAL_RETRIES) break;
  if (depth >= MAX_MANUAL_RETRIES) throw new JobError(`retry limit reached (${MAX_MANUAL_RETRIES} retries of this request)`, 409);
  return createJob({
    findingId: j.findingId, repositoryId: j.repositoryId, actor, idempotencyKey,
    target: { ...j.target, requestedAt: new Date().toISOString() }, config: j.config, limits: j.limits, maxAttempts: j.maxAttempts, retryOf: j.id,
  });
}

// ─── worker side ──────────────────────────────────────────────────────────────

const leaseUntil = (ms: number) => sql`now() + (${ms} * interval '1 millisecond')`;

/** Atomically claim the oldest queued job: status → running, attempt + 1 (fencing token), lease. */
export async function claimNextJob(workerId: string, leaseMs: number): Promise<Job | null> {
  return db.transaction(async (tx) => {
    const [next] = await tx.select({ id: analysisJob.id }).from(analysisJob).where(eq(analysisJob.status, "queued"))
      .orderBy(analysisJob.createdAt).limit(1).for("update", { skipLocked: true });
    if (!next) return null;
    const [j] = await tx.update(analysisJob).set({
      status: "running", stage: "evidence-and-model", attempt: sql`${analysisJob.attempt} + 1`, leaseOwner: workerId,
      leaseExpiresAt: leaseUntil(leaseMs), heartbeatAt: sql`now()`, startedAt: sql`coalesce(${analysisJob.startedAt}, now())`, updatedAt: sql`now()`,
    }).where(and(eq(analysisJob.id, next.id), eq(analysisJob.status, "queued"))).returning();
    return j ?? null;
  });
}

const fenced = (j: Pick<Job, "id" | "attempt">, workerId: string) =>
  and(eq(analysisJob.id, j.id), eq(analysisJob.attempt, j.attempt), eq(analysisJob.leaseOwner, workerId), eq(analysisJob.status, "running"));

/** Extend the lease and record progress. ok=false → the lease was lost (stop work, do not finalize). */
export async function heartbeatJob(j: Pick<Job, "id" | "attempt">, workerId: string, leaseMs: number, progress: Record<string, unknown>) {
  const [u] = await db.update(analysisJob).set({
    leaseExpiresAt: leaseUntil(leaseMs), heartbeatAt: sql`now()`, updatedAt: sql`now()`,
    progress: sql`${analysisJob.progress} || ${JSON.stringify(progress)}::jsonb`,
  }).where(fenced(j, workerId)).returning({ cancelRequestedAt: analysisJob.cancelRequestedAt });
  return { ok: !!u, cancelRequested: !!u?.cancelRequestedAt };
}

/** Recover running jobs whose lease expired (worker crashed or stopped without finishing). */
export async function recoverExpiredJobs(): Promise<{ id: string; to: Job["status"] }[]> {
  return db.transaction(async (tx) => {
    const expired = await tx.select().from(analysisJob)
      .where(and(eq(analysisJob.status, "running"), lt(analysisJob.leaseExpiresAt, sql`now()`))).for("update", { skipLocked: true });
    const out: { id: string; to: Job["status"] }[] = [];
    for (const j of expired) {
      const recoveries = [...(((j.progress ?? {}) as { recoveries?: unknown[] }).recoveries ?? []), { attempt: j.attempt, at: new Date().toISOString(), worker: j.leaseOwner }];
      const mock = (j.config as { provider?: string }).provider === "mock";
      let set: Partial<typeof analysisJob.$inferInsert>;
      if (j.cancelRequestedAt) {
        set = { status: "cancelled", failure: { kind: "cancelled", executionStopped: "unknown", message: "cancellation was requested; the worker was lost before it reported whether execution stopped" } };
      } else if (mock && j.attempt < j.maxAttempts) {
        set = { status: "queued" }; // safe: mock calls are free and nothing is written before finalize
      } else if (mock) {
        set = { status: "failed", failure: { kind: "attempts_exhausted", retryable: true, message: `the worker was lost on all ${j.attempt} attempts` } };
      } else {
        set = { status: "interrupted", failure: { kind: "interrupted", uncertain: true, retryable: true,
          message: "the worker was lost while a model request may have been in flight — outcome and spend unknown; not retried automatically" } };
      }
      const terminal = set.status !== "queued";
      await tx.update(analysisJob).set({
        ...set, stage: terminal ? "done" : "queued", leaseOwner: null, leaseExpiresAt: null, updatedAt: sql`now()`,
        progress: { ...(j.progress ?? {}), recoveries }, ...(terminal ? { finishedAt: sql`now()` } : {}),
      }).where(and(eq(analysisJob.id, j.id), eq(analysisJob.attempt, j.attempt), eq(analysisJob.status, "running")));
      out.push({ id: j.id, to: set.status! });
    }
    return out;
  });
}

export type ExecOutcome =
  | { kind: "succeeded"; verdict?: VerdictInsert; writeSkipped?: string; result: Record<string, unknown>; usage: Record<string, unknown>; evidence: Record<string, unknown> }
  | { kind: "failed" | "cancelled"; failure: Record<string, unknown>; usage: Record<string, unknown>; evidence: Record<string, unknown>; result?: Record<string, unknown> };

/** Finalize an attempt — only if it still holds the lease. Inserts the AI verdict here (or records
 *  writeSkipped when a human decision exists), so the result and the job state commit together. */
export async function finalizeJob(j: Pick<Job, "id" | "attempt">, workerId: string, out: ExecOutcome): Promise<{ ok: true; job: Job } | { ok: false; reason: "stale" }> {
  return db.transaction(async (tx) => {
    const [cur] = await tx.select().from(analysisJob).where(fenced(j, workerId)).for("update");
    if (!cur) return { ok: false as const, reason: "stale" as const };
    let o = out;
    if (cur.cancelRequestedAt && o.kind === "succeeded") {
      o = { kind: "cancelled", usage: o.usage, evidence: o.evidence, result: { discardedOutcome: o.result.outcome },
        failure: { kind: "cancelled", executionStopped: false, message: "cancellation was requested while the analysis ran; it completed before it could be stopped and its result was discarded" } };
    }
    let resultVerdictId: string | null = null;
    let result = o.result ?? {};
    if (o.kind === "succeeded" && o.verdict) {
      const [human] = await tx.select({ id: verdict.id }).from(verdict)
        .where(and(eq(verdict.findingId, cur.findingId), eq(verdict.decidedBy, "human"), eq(verdict.superseded, false))).limit(1);
      if (human) {
        // A person already decided this finding; their verdict wins. Keep the AI's assessment as a
        // SUPERSEDED history row so the "AI assessments" tab still shows its reasoning + transcript
        // (currentVerdict / the decision display ignore superseded agent rows, so the human decision
        // stays authoritative). resultVerdictId stays null so the disposition coordinator never acts
        // on it. writeSkipped is kept so Activity and the run totals reflect that the human was kept.
        await tx.insert(verdict).values({ ...o.verdict, superseded: true, provenance: { ...(o.verdict.provenance ?? {}), jobId: cur.id, jobAttempt: cur.attempt, supersededByHuman: human.id } });
        result = { ...result, writeSkipped: "a human verdict is current — the AI assessment is kept as a superseded record, not written over the human decision" };
      } else {
        const [v] = await tx.insert(verdict).values({ ...o.verdict, provenance: { ...(o.verdict.provenance ?? {}), jobId: cur.id, jobAttempt: cur.attempt } }).returning({ id: verdict.id });
        resultVerdictId = v!.id;
      }
    } else if (o.kind === "succeeded" && o.writeSkipped) result = { ...result, writeSkipped: o.writeSkipped };
    const [u] = await tx.update(analysisJob).set({
      status: o.kind, stage: "done", finishedAt: sql`now()`, updatedAt: sql`now()`, leaseOwner: null, leaseExpiresAt: null,
      usage: o.usage, evidence: o.evidence, result, resultVerdictId, failure: o.kind === "succeeded" ? null : o.failure,
    }).where(eq(analysisJob.id, cur.id)).returning();
    return { ok: true as const, job: u! };
  });
}
