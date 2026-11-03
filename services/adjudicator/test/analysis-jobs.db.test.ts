/**
 * Durable analysis jobs — failure paths, with the offline MOCK provider (no paid calls, no GitLab):
 * duplicate submission, competing claims, restart recovery, stale-worker fencing, cancellation before
 * and during execution, attempt / retry bounds, human-decision precedence through completion,
 * recovery and reruns, repository authorization, and experiment isolation.
 * PGlite by default; real Postgres with TEST_DATABASE_URL (the claim race is meaningful there).
 */
import { describe, expect, test } from "bun:test";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { eq, sql } from "../../ingestion/test/sql.ts";
import { db } from "@agentic-security-review/ingestion/db";
import { analysisJob, verdict } from "@agentic-security-review/ingestion/schema";
import { recordAnalystDecision } from "@agentic-security-review/ingestion/queries";
import { claimNextJob, createJob, finalizeJob, getJob, heartbeatJob, recoverExpiredJobs, requestCancel, retryJob, MAX_ACTIVE_PER_ACTOR, type Job } from "@agentic-security-review/ingestion/jobs";
import { hashToken, type AuthConfig } from "@agentic-security-review/ingestion/auth";
import { makeApp } from "../../ingestion/src/index.ts";
import { persistParsedScan } from "../../ingestion/src/pipeline/upsert.ts";
import { adjudicateFinding } from "../src/core/runner.ts";
import { executeAssessment, planAssessment, processOne, runClaimedJob, type Executor } from "../src/product/jobs.ts";
import { seedFixture } from "../src/product/fixture.ts";

const run = `jb${Date.now().toString(36)}`;
const REPO = `jobs/${run}`, OTHER = `other/${run}`;
let n = 0;
async function newFinding(repo = REPO): Promise<{ id: string; repositoryId: string }> {
  const id = `${run}-${++n}`;
  await persistParsedScan({
    repository: { source: "gitlab", pathWithNamespace: repo },
    scan: { toolKey: "semgrep", scanType: "sast", ingestionSource: "file", sourceRef: `ci-${id}.sarif` },
    observations: [{ findingClass: "sast", title: `Finding ${id}`, category: "SQL Injection", cwe: "CWE-89", normalizedSeverity: "high",
      toolFindingId: id, findingLocation: { file: "src/db.ts", line: 20 }, location: { file: "src/db.ts", line: 20, snippet: "db.query(sql)" },
      fingerprintHints: { toolInstanceId: id }, raw: {} }],
  });
  return (await db.query.finding.findFirst({ columns: { id: true, repositoryId: true }, where: (f, { eq }) => eq(f.title, `Finding ${id}`) }))!;
}
const plan = planAssessment("sast");
let k = 0;
const key = () => `key-${run}-${++k}`;
const enqueue = async (f: { id: string; repositoryId: string }, actor = "user:alice", idem = key()) =>
  createJob({ findingId: f.id, repositoryId: f.repositoryId, actor, idempotencyKey: idem, target: {}, config: plan.config, limits: plan.limits });
const expireLease = (id: string) => db.update(analysisJob).set({ leaseExpiresAt: sql`now() - interval '1 second'` }).where(eq(analysisJob.id, id));
const agentVerdicts = (fid: string) => db.select().from(verdict).where(sql`${verdict.findingId} = ${fid} and ${verdict.decidedBy} <> 'human'`);
const transcriptDir = await mkdtemp(join(tmpdir(), "jobs-"));
process.chdir(transcriptDir); // the executor writes transcripts under ./data — keep them out of the repo
/** Drain the queue with one worker until it is idle. */
async function drain(workerId = "w1", execute?: Executor) {
  for (let i = 0; i < 20; i++) { const r = await processOne({ workerId, execute }); if (!r.ran) return; }
}

describe("submission", () => {
  test("a repeated submission returns the same job; a second request while active does not queue duplicate work", async () => {
    const f = await newFinding();
    const idem = key();
    const a = await enqueue(f, "user:alice", idem);
    const b = await enqueue(f, "user:alice", idem);
    expect(a.created).toBe(true);
    expect(b).toMatchObject({ created: false, reason: "duplicate_submission", job: { id: a.job.id } });
    const c = await enqueue(f); // a different, deliberate request while the first is still queued
    expect(c).toMatchObject({ created: false, reason: "active_job", job: { id: a.job.id } });
    const raced = await Promise.all([enqueue(f, "user:bob"), enqueue(f, "user:carol")]);
    expect(raced.every((r) => r.job.id === a.job.id && !r.created)).toBe(true);
    await drain();
    const rerun = await enqueue(f); // after completion a deliberate rerun is a new job
    expect(rerun.created).toBe(true);
    expect(rerun.job.id).not.toBe(a.job.id);
    await drain();
  });

  test("active jobs per analyst are bounded", async () => {
    const actor = `user:busy-${run}`;
    for (let i = 0; i < MAX_ACTIVE_PER_ACTOR; i++) await enqueue(await newFinding(), actor);
    expect((await (enqueue(await newFinding(), actor).catch((e) => e)) as { status?: number }).status).toBe(429);
    await drain();
  });
});

describe("claiming, leases and recovery", () => {
  test("competing claims: exactly one worker holds the job", async () => {
    const { job } = await enqueue(await newFinding());
    const claims = await Promise.all([claimNextJob("A", 30_000), claimNextJob("B", 30_000), claimNextJob("C", 30_000)]);
    const mine = claims.filter((c) => c?.id === job.id);
    expect(mine).toHaveLength(1);
    expect(mine[0]).toMatchObject({ status: "running", attempt: 1 });
    await runClaimedJob(mine[0]!, { workerId: mine[0]!.leaseOwner! });
    await drain();
  });

  test("restart: a job whose worker died is recovered and completed by the next worker", async () => {
    const f = await newFinding();
    const { job } = await enqueue(f);
    const claimed = (await claimNextJob("dead-worker", 30_000))!;
    expect(claimed.id).toBe(job.id);
    await expireLease(job.id); // the worker process is gone; its lease runs out
    await drain("fresh-worker");
    const done = (await getJob(job.id))!;
    expect(done).toMatchObject({ status: "succeeded", attempt: 2 });
    expect((done.progress as any).recoveries).toEqual([expect.objectContaining({ attempt: 1, worker: "dead-worker" })]);
    expect(done.resultVerdictId).not.toBeNull();
    expect(await agentVerdicts(f.id)).toHaveLength(1); // the dead attempt left nothing behind
  });

  test("a stale worker can neither heartbeat nor finalize a newer attempt", async () => {
    const f = await newFinding();
    const { job } = await enqueue(f);
    const a = (await claimNextJob("A", 30_000))!;
    await expireLease(job.id);
    expect(await recoverExpiredJobs()).toContainEqual({ id: job.id, to: "queued" });
    const b = (await claimNextJob("B", 30_000))!;
    expect(b.attempt).toBe(2);
    expect((await heartbeatJob(a, "A", 30_000, {})).ok).toBe(false);
    const out = await executeAssessment(a, { progress: {}, checkpoint: async () => {} });
    expect(await finalizeJob(a, "A", out)).toEqual({ ok: false, reason: "stale" });
    expect(await agentVerdicts(f.id)).toHaveLength(0); // A's result was discarded
    await runClaimedJob(b, { workerId: "B" });
    expect((await getJob(job.id))!.status).toBe("succeeded");
    expect(await agentVerdicts(f.id)).toHaveLength(1);
    expect(await finalizeJob(b, "B", out)).toEqual({ ok: false, reason: "stale" }); // no double finalization
  });

  test("automatic retries are bounded; non-mock execution is never retried blindly", async () => {
    const { job } = await enqueue(await newFinding());
    for (let i = 0; i < 2; i++) { await claimNextJob(`crash-${i}`, 30_000); await expireLease(job.id); await recoverExpiredJobs(); }
    expect(await getJob(job.id)).toMatchObject({ status: "failed", attempt: 2, failure: { kind: "attempts_exhausted", retryable: true } });

    const g = await newFinding();
    const [paid] = await db.insert(analysisJob).values({ findingId: g.id, repositoryId: g.repositoryId, requestedBy: "user:alice", idempotencyKey: key(),
      config: { provider: "trusted-gateway" }, limits: {} }).returning();
    await claimNextJob("paid-worker", 30_000);
    await expireLease(paid!.id);
    await recoverExpiredJobs();
    expect(await getJob(paid!.id)).toMatchObject({ status: "interrupted", failure: { kind: "interrupted", uncertain: true } });
    expect((await claimNextJob("anyone", 30_000))?.id).not.toBe(paid!.id); // stays interrupted
  });

  test("manual retry: only failed-retryable or interrupted jobs, bounded per chain", async () => {
    const { job } = await enqueue(await newFinding());
    const failing: Executor = async () => ({ kind: "failed", failure: { kind: "model_error", retryable: true, message: "gateway 502" }, usage: {}, evidence: {} });
    await drain("w", failing);
    let last = (await getJob(job.id))!;
    for (let i = 0; i < 3; i++) {
      const r = await retryJob(last.id, "user:alice", key());
      expect(r.created).toBe(true);
      expect(r.job.retryOf).toBe(last.id);
      await drain("w", failing);
      last = (await getJob(r.job.id))!;
    }
    expect((await retryJob(last.id, "user:alice", key()).catch((e) => e)).message).toContain("retry limit");
    const limited = await enqueue(await newFinding());
    await drain("w", async () => ({ kind: "failed", failure: { kind: "limit_exceeded", retryable: false, message: "cap exceeded: maxTokens" }, usage: {}, evidence: {} }));
    expect((await retryJob(limited.job.id, "user:alice", key()).catch((e) => e)).status).toBe(409);
  });
});

describe("cancellation", () => {
  test("queued: cancelled at once and never executed", async () => {
    const f = await newFinding();
    const { job } = await enqueue(f);
    expect((await requestCancel(job.id, "user:alice")).effect).toBe("cancelled");
    await drain();
    expect(await getJob(job.id)).toMatchObject({ status: "cancelled", attempt: 0, failure: { executionStopped: true } });
    expect(await agentVerdicts(f.id)).toHaveLength(0);
    expect((await requestCancel(job.id, "user:alice").catch((e) => e)).status).toBe(409);
  });

  test("running, at a source-code boundary: execution stops, nothing is recorded", async () => {
    const ids = await seedFixture(); // the fixture finding fetches source → real boundaries
    const { job } = await createJob({ findingId: ids.hardcodedKey, repositoryId: (await db.query.finding.findFirst({ where: (x, { eq }) => eq(x.id, ids.hardcodedKey) }))!.repositoryId,
      actor: "user:alice", idempotencyKey: key(), target: {}, config: plan.config, limits: plan.limits });
    let calls = 0;
    await drain("w", (j, ctl) => executeAssessment(j, { ...ctl, async checkpoint() { if (++calls === 2) await requestCancel(j.id, "user:alice"); return ctl.checkpoint(); } }));
    const done = (await getJob(job.id))!;
    expect(done).toMatchObject({ status: "cancelled", failure: { kind: "cancelled", executionStopped: true }, resultVerdictId: null });
    // The frozen revision resolver swallows errors from its commitAt/branchHead requests
    // (`.catch(() => null)`), so the stop takes effect at the next source request that propagates —
    // the first file read. Either way the runner never returned: no model call ran, nothing recorded.
    expect(calls).toBeGreaterThanOrEqual(2);
    expect(calls).toBeLessThanOrEqual(4);
    expect((done.usage as any).accounting).toBe("partial");
  });

  test("running past the last boundary: completion is recorded as cancelled, result discarded — not claimed stopped", async () => {
    const f = await newFinding();
    const { job } = await enqueue(f);
    await drain("w", async (j, ctl) => { const out = await executeAssessment(j, ctl); await requestCancel(j.id, "user:alice"); return out; });
    expect(await getJob(job.id)).toMatchObject({ status: "cancelled", resultVerdictId: null, failure: { kind: "cancelled", executionStopped: false } });
    expect(await agentVerdicts(f.id)).toHaveLength(0);
  });
});

describe("human decisions and usage accounting", () => {
  test("decided before: the job succeeds with writeSkipped; the AI assessment is kept as superseded; reruns too", async () => {
    const f = await newFinding();
    await recordAnalystDecision({ findingId: f.id, actorId: "alice", outcome: "supported_tp", rationale: "real", evidence: [{ file: "src/db.ts", line: 20 }] });
    for (let i = 0; i < 2; i++) {
      const { job } = await enqueue(f);
      await drain();
      const d = (await getJob(job.id))!;
      // the run never becomes the current verdict (resultVerdictId null), but its assessment is kept
      expect(d).toMatchObject({ status: "succeeded", resultVerdictId: null });
      expect((d.result as any).writeSkipped).toContain("human verdict");
    }
    // one superseded AI row per run — history, never current (human decision stays authoritative)
    const ai = await agentVerdicts(f.id);
    expect(ai).toHaveLength(2);
    expect(ai.every((v) => v.superseded)).toBe(true);
  });

  test("decided DURING execution: finalize keeps the AI assessment as superseded, not current", async () => {
    const f = await newFinding();
    const { job } = await enqueue(f);
    await drain("w", async (j, ctl) => {
      const out = await executeAssessment(j, ctl);
      await recordAnalystDecision({ findingId: f.id, actorId: "alice", outcome: "refuted_fp", rationale: "parameterized upstream", evidence: [{ file: "src/db.ts", line: 20 }] });
      return out;
    });
    const d = (await getJob(job.id))!;
    expect(d).toMatchObject({ status: "succeeded", resultVerdictId: null });
    expect((d.result as any).writeSkipped).toContain("human verdict");
    const ai = await agentVerdicts(f.id);
    expect(ai).toHaveLength(1);
    expect(ai[0]!.superseded).toBe(true);
  });

  test("decided while a crashed job awaits recovery: the recovered attempt keeps its assessment as superseded", async () => {
    const f = await newFinding();
    const { job } = await enqueue(f);
    await claimNextJob("dying", 30_000);
    await recordAnalystDecision({ findingId: f.id, actorId: "alice", outcome: "inconclusive", rationale: "needs the config file" });
    await expireLease(job.id);
    await drain("survivor");
    expect(await getJob(job.id)).toMatchObject({ status: "succeeded", attempt: 2, resultVerdictId: null });
    const ai = await agentVerdicts(f.id);
    expect(ai).toHaveLength(1);
    expect(ai[0]!.superseded).toBe(true);
  });

  test("usage is recorded with its accounting basis; USD is unknown, never zero", async () => {
    const { job } = await enqueue(await newFinding());
    await drain();
    const u = (await getJob(job.id))!.usage as any;
    expect(u).toMatchObject({ accounting: "not_billable_mock", usd: null, usdNote: expect.stringContaining("USD cost unknown") });
    expect(typeof u.tokens).toBe("number");
  });

  test("the job reports the outcome actually written, not the runner's pre-gate outcome", async () => {
    const ids = await seedFixture(); // path traversal: unpinned evidence → the gate downgrades a would-be TP
    const repositoryId = (await db.query.finding.findFirst({ where: (x, { eq }) => eq(x.id, ids.pathTraversal) }))!.repositoryId;
    const { job } = await createJob({ findingId: ids.pathTraversal, repositoryId, actor: "user:alice", idempotencyKey: key(), target: {}, config: plan.config, limits: plan.limits });
    await drain();
    const d = (await getJob(job.id))!;
    if (!d.resultVerdictId) return; // decided by another suite in this process → writeSkipped, nothing to compare
    const [v] = await db.select().from(verdict).where(eq(verdict.id, d.resultVerdictId));
    const r = d.result as any;
    expect(r.outcome).toBe(v!.outcome);
    expect(r.gated).toBe(r.runnerOutcome !== v!.outcome);
  });
});

describe("API authorization and experiment isolation", () => {
  const auth: AuthConfig = { mode: "tokens", entries: [
    { id: "alice", tokenSha256: hashToken("t-alice"), roles: ["analyst"], repos: [REPO] },
    { id: "vic", tokenSha256: hashToken("t-vic"), roles: ["viewer"], repos: [REPO] },
    { id: "ci", tokenSha256: hashToken("t-ci"), roles: ["ingest", "viewer"], repos: [REPO] },
    { id: "bob", tokenSha256: hashToken("t-bob"), roles: ["analyst"], repos: [OTHER] },
  ] };
  const app = makeApp({ auth, analysis: { provider: "mock", worker: false, plan: (c) => planAssessment(c) } });
  const call = async (method: string, path: string, tok?: string, headers: Record<string, string> = {}, body?: unknown) => {
    const h: Record<string, string> = { ...headers };
    if (tok) h.authorization = `Bearer ${tok}`;
    if (body !== undefined) h["content-type"] = "application/json";
    const r = await app.handle(new Request(`http://local${path}`, { method, headers: h, body: body === undefined ? undefined : JSON.stringify(body) }));
    return { status: r.status, json: await r.json().catch(() => null) as any };
  };

  test("request / inspect / cancel / retry respect role and repository", async () => {
    const f = await newFinding();
    const idem = { "idempotency-key": key() };
    const created = await call("POST", `/api/findings/${f.id}/assessments`, "t-alice", idem);
    expect(created.status).toBe(202);
    expect(created.json.job).toMatchObject({ status: "queued", requestedBy: "user:alice", config: { provider: "mock" } });
    expect((await call("POST", `/api/findings/${f.id}/assessments`, "t-alice", idem)).json).toMatchObject({ created: false, reason: "duplicate_submission" });
    const jid = created.json.job.id;
    // viewer and ingest roles cannot execute or control
    for (const tok of ["t-vic", "t-ci"]) {
      expect((await call("POST", `/api/findings/${f.id}/assessments`, tok, { "idempotency-key": key() })).status).toBe(403);
      expect((await call("POST", `/api/jobs/${jid}/cancel`, tok)).status).toBe(403);
    }
    expect((await call("GET", `/api/jobs/${jid}`, "t-vic")).status).toBe(200);
    // another repository's analyst sees and controls nothing
    expect((await call("GET", `/api/jobs/${jid}`, "t-bob")).status).toBe(403);
    expect((await call("GET", `/api/findings/${f.id}/jobs`, "t-bob")).status).toBe(403);
    expect((await call("POST", `/api/jobs/${jid}/cancel`, "t-bob")).status).toBe(403);
    expect((await call("POST", `/api/jobs/${jid}/retry`, "t-bob", { "idempotency-key": key() })).status).toBe(403);
    expect(((await call("GET", "/api/jobs", "t-bob")).json as any[]).some((j) => j.id === jid)).toBe(false);
    expect((await call("GET", `/api/jobs/${jid}`)).status).toBe(401);
    // the client cannot pick provider, model or endpoint
    expect((await call("POST", `/api/findings/${f.id}/assessments`, "t-alice", { "idempotency-key": key() }, { provider: "trusted-gateway", url: "http://evil" })).status).toBe(400);
    expect((await call("POST", `/api/findings/${f.id}/assessments`, "t-alice")).status).toBe(400); // no idempotency key
    expect((await call("POST", `/api/jobs/${jid}/cancel`, "t-alice")).json.effect).toBe("cancelled");
    expect((await call("POST", `/api/jobs/${jid}/retry`, "t-alice", { "idempotency-key": key() })).status).toBe(409); // cancelled ≠ retryable
  });

  test("job results stay out of experiments, and experiments stay out of jobs and verdicts", async () => {
    const f = await newFinding();
    const { job } = await enqueue(f);
    await drain();
    const cells = await db.query.strategyResult.findMany({ where: (r, { eq }) => eq(r.findingId, f.id) });
    expect(cells).toHaveLength(0);
    const linked = (await getJob(job.id))!.resultVerdictId;
    const before = (await agentVerdicts(f.id)).length;
    await adjudicateFinding(f.id, "b0-single", { experimentId: `exp-${run}`, transcriptDir }, { source: undefined });
    expect((await agentVerdicts(f.id)).length).toBe(before);
    expect((await db.select().from(analysisJob).where(eq(analysisJob.findingId, f.id))).map((j: Job) => j.id)).toEqual([job.id]);
    const v = (await agentVerdicts(f.id)).find((x) => x.id === linked)!;
    expect((v.provenance as any).jobId).toBe(job.id);
  });
});
