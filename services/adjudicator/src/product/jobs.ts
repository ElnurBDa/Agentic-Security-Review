/**
 * Analysis-job worker: one worker, concurrency one. Executes queued jobs through the UNCHANGED
 * adjudicator entry point (`adjudicateFinding`, frozen by the public evaluation contract) and records the
 * outcome through the guarded job store (ingestion src/db/jobs.ts).
 *
 * What it can and cannot do, given the frozen interfaces:
 *  · execution limits are the strategy's per-case caps enforced inside the runner (calls, tokens,
 *    wall time, fetches); they are recorded on the job, not changed.
 *  · the only boundaries a job can act at are (1) before execution starts and (2) every source-code
 *    request (the injected SourceClient): a cancellation or a lost lease stops execution there. There
 *    is no hook between model calls; a request already sent to a provider is never claimed aborted.
 *  · the runner's verdict write is captured (`verdictCapture`) and inserted by `finalizeJob` in the
 *    job's own transaction, so failures, cancellations and stale attempts leave no verdict, and a
 *    human decision recorded meanwhile wins (`writeSkipped`).
 *  · providers: the offline MOCK provider always; a paid provider (trusted gateway / Gemini) ONLY when
 *    ANALYSIS_PAID_PROVIDERS=on AND the process-level spend guard is installed (enablePaidExecution —
 *    the control-plane worker does this with a mandatory token ceiling). Otherwise a paid job fails
 *    as a non-retryable configuration error before any model call.
 *  · run jobs (control plane): config.mode "experiment" / "benchmark" writes strategy_result under
 *    config.batchLabel and NEVER a production verdict; config.runConfig carries rounds/K/M/extra.
 */
import { hostname } from "node:os";
import { randomUUID } from "node:crypto";
import { findingDetail, verdictCapture, type VerdictInsert } from "@agentic-security-review/ingestion/queries";
import {
  claimNextJob, finalizeJob, getJob, heartbeatJob, recoverExpiredJobs, type ExecOutcome, type Job,
} from "@agentic-security-review/ingestion/jobs";
import { adjudicateFinding, HUMAN_VERDICT_SKIP, resolveStrategyKey } from "../core/runner.ts";
import { getStrategy } from "../strategies/index.ts";
import { DEFAULT_CAPS } from "../core/models.ts";
import { defaultSourceClient } from "../evidence.ts";
import type { SourceClient } from "../provenance.ts";
import { fixtureSourceClient } from "./fixture.ts";

const ROLES = ["av", "av-anti", "ah", "judge", "triage", "classifier"] as const;
export const DEFAULT_LEASE_MS = 30_000;
const USD_UNKNOWN = "USD cost unknown — no provider pricing is configured";

/** Paid execution switch for THIS process: set only once the spend guard is in place. */
let paidGuard: { cap: number; state: () => Record<string, unknown> } | null = null;
export function enablePaidExecution(g: { cap: number; state: () => Record<string, unknown> }) { paidGuard = g; }
export function paidExecutionState() { return paidGuard ? { enabled: true, cap: paidGuard.cap, ...paidGuard.state() } : { enabled: false }; }

/** Why this job may not execute on this worker (undefined = it may). */
export function executionRefusal(cfg: { provider?: string }): string | undefined {
  if (cfg.provider === "mock") {
    return process.env.LLM_PROVIDER === "mock" ? undefined
      : "offline mock execution needs the worker started with LLM_PROVIDER=mock";
  }
  if (process.env.ANALYSIS_PAID_PROVIDERS !== "on") return `paid provider "${cfg.provider}" is disabled on this server (ANALYSIS_PAID_PROVIDERS is not "on")`;
  if (!paidGuard) return "paid execution requires the process-level spend guard, which is not installed on this worker";
  return undefined;
}

/** Server-side execution plan for a finding (the client cannot choose provider, model or endpoint). */
export function planAssessment(findingClass: string, o: { provider?: "mock"; leaseMs?: number } = {}) {
  const provider = o.provider ?? "mock";
  if (provider !== "mock") throw new Error("only the offline mock provider is enabled for analysis jobs");
  const strategy = resolveStrategyKey("auto", { findingClass });
  const caps = { ...DEFAULT_CAPS, ...(getStrategy(strategy).meta.caps ?? {}) };
  return {
    config: { strategy: "auto", resolvedStrategy: strategy, provider, model: "mock", roleModels: Object.fromEntries(ROLES.map((r) => [r, { provider, model: "mock" }])) },
    limits: { perCaseCaps: caps, enforcedBy: "adjudicator runner (frozen) — per case", maxAttempts: 2, leaseMs: o.leaseMs ?? DEFAULT_LEASE_MS },
  };
}

export class JobStop extends Error {
  constructor(readonly why: "cancelled" | "lease_lost") { super(`analysis job stopped: ${why}`); }
}

export interface JobControl {
  /** Throws JobStop if the job was cancelled or the lease was lost (checked against the database). */
  checkpoint(): Promise<void>;
  progress: Record<string, number | string>;
}
export type Executor = (job: Job, ctl: JobControl) => Promise<ExecOutcome>;

/** Source client that is an execution boundary: every request first checks cancellation / lease. */
function boundarySource(src: SourceClient | undefined, ctl: JobControl): SourceClient | undefined {
  if (!src) return undefined;
  const gate = async <T>(f: () => Promise<T>) => { await ctl.checkpoint(); ctl.progress.sourceRequests = Number(ctl.progress.sourceRequests ?? 0) + 1; return f(); };
  return {
    file: (p, path, ref) => gate(() => src.file(p, path, ref)),
    commitAt: (p, b, u) => gate(() => src.commitAt(p, b, u)),
    branchHead: (p, b) => gate(() => src.branchHead(p, b)),
    ...(src.tree ? { tree: (p: string, r: string) => gate(() => src.tree!(p, r)) } : {}),
    ...(src.searchBlobs ? { searchBlobs: (p: string, q: string, r: string) => gate(() => src.searchBlobs!(p, q, r)) } : {}),
  };
}

const paidUsage = (cost?: { calls: number; tokens: number; ms: number; fetches: number }) => ({
  ...(cost ?? {}), accounting: cost ? "metered" : "partial",
  note: cost ? "Paid provider — tokens as reported by the gateway, metered by the runner and charged against the spend guard."
    : "Execution stopped before the runner reported usage; requests already sent may have been billed (see the spend-guard ledger).",
  usd: null, usdNote: USD_UNKNOWN,
});

const mockUsage = (cost?: { calls: number; tokens: number; ms: number; fetches: number }) => ({
  ...(cost ?? {}), accounting: cost ? "not_billable_mock" : "partial",
  note: cost ? "Offline mock provider — no billable usage. Token figures are the runner's internal estimate."
    : "Execution stopped before the runner reported usage; nothing billable ran (mock provider).",
  usd: null, usdNote: USD_UNKNOWN,
});

/** Strip any connection API key from role models before they are persisted to a verdict row. */
const redactRoleModelsRecord = (rm: Record<string, unknown> | undefined) =>
  rm
    ? Object.fromEntries(
        Object.entries(rm).map(([role, m]) => [role, m && typeof m === "object" ? (({ apiKey, ...rest }) => rest)(m as Record<string, unknown>) : m]),
      )
    : rm;

/** Default executor: one `adjudicateFinding` production run with the write captured. */
export const executeAssessment: Executor = async (job, ctl) => {
  const cfg = job.config as {
    provider?: string; strategy?: string; roleModels?: Record<string, unknown>;
    mode?: "production" | "experiment" | "benchmark"; batchLabel?: string; runConfig?: Record<string, unknown>;
  };
  const usageOf = (cost?: { calls: number; tokens: number; ms: number; fetches: number }) => cfg.provider === "mock" ? mockUsage(cost) : paidUsage(cost);
  const failed = (kind: string, message: string, retryable: boolean, usage = usageOf()): ExecOutcome =>
    ({ kind: "failed", failure: { kind, message, retryable }, usage, evidence: {} });
  const refusal = executionRefusal(cfg);
  if (refusal) return failed("configuration", refusal, false);
  const experiment = cfg.mode === "experiment" || cfg.mode === "benchmark";
  if (experiment && !cfg.batchLabel) return failed("configuration", "an experiment job needs config.batchLabel", false);
  try { await ctl.checkpoint(); }
  catch (e) { if (e instanceof JobStop) return stopped(e, undefined); throw e; }
  // demo pacing for the offline mock only (makes live progress visible); never for paid providers
  const delay = cfg.provider === "mock" ? Number(process.env.ANALYSIS_MOCK_DELAY_MS ?? 0) : 0;
  if (delay > 0) {
    await new Promise((r) => setTimeout(r, delay));
    try { await ctl.checkpoint(); } catch (e) { if (e instanceof JobStop) return stopped(e, undefined); throw e; }
  }

  const detail = await findingDetail(job.findingId);
  if (!detail) return failed("not_found", "the finding no longer exists", false);
  const fixture = (detail.repository?.metadata as Record<string, unknown> | null)?.fixture === true;
  const source = boundarySource(fixture ? fixtureSourceClient() : defaultSourceClient(), ctl);
  const capture = { rows: [] as VerdictInsert[] };
  let sv: Awaited<ReturnType<typeof adjudicateFinding>>;
  try {
    const config = { ...(cfg.runConfig ?? {}), roleModels: cfg.roleModels as never };
    sv = await verdictCapture.run(capture, () => adjudicateFinding(job.findingId, cfg.strategy ?? "auto",
      experiment
        ? { experimentId: cfg.batchLabel, config, transcriptDir: "./data/transcripts/runs" }
        : { write: true, config, transcriptDir: "./data/transcripts/jobs" },
      { source, loadDetail: async () => detail }));
  } catch (e) {
    if (e instanceof JobStop) return stopped(e, undefined);
    return failed("execution_error", e instanceof Error ? e.message : String(e), true);
  }
  if (!sv) return failed("not_found", "the finding no longer exists", false);
  const usage = usageOf(sv.cost);
  const evidence = (sv.signals?.provenance ?? {}) as Record<string, unknown>;
  // a stop thrown inside a strategy's code fetch is caught by the runner and surfaces as sv.error
  if (sv.error?.startsWith("analysis job stopped:")) return stopped(new JobStop(sv.error.endsWith("cancelled") ? "cancelled" : "lease_lost"), usage, evidence);
  if (sv.error) {
    const limit = sv.reasoning.startsWith("budget:");
    return { kind: "failed", usage, evidence, failure: { kind: limit ? "limit_exceeded" : "model_error", message: sv.error, retryable: !limit,
      ...(limit ? { limit: sv.reasoning.replace(/^budget:\s*/, "") } : {}) } };
  }
  // `outcome` = what the production gate lets through (the verdict actually written: unverified or
  // snippet-only evidence downgrades a would-be TP/FP to inconclusive); `runnerOutcome` = before it.
  const base = { runnerOutcome: sv.outcome, confidence: sv.confidence, strategy: sv.strategy, escalateHuman: sv.escalateHuman, transcriptRef: sv.transcriptRef };
  // experiment cells are recorded by the runner in strategy_result; the job only reports them
  if (experiment) return { kind: "succeeded", result: { ...base, outcome: sv.outcome, experiment: { batchLabel: cfg.batchLabel } }, usage, evidence };
  if (sv.writeSkipped) {
    // A finding the person already decided: the production gate never writes over a human verdict,
    // so nothing was captured. Keep the AI assessment anyway — finalizeJob stores it as a SUPERSEDED
    // row so the "AI assessments" tab shows the reasoning + transcript (the human verdict stays
    // authoritative). Other skips (stale finding) still record nothing. pending is a human-escalation
    // marker, not a storable outcome, so it maps to inconclusive for the kept row.
    if (sv.writeSkipped === HUMAN_VERDICT_SKIP) {
      const verdict: VerdictInsert = {
        findingId: job.findingId, outcome: sv.outcome, decidedBy: "adjudicator",
        confidence: sv.confidence, reasoning: sv.reasoning, evidence: sv.citations as never, transcriptRef: sv.transcriptRef,
        provenance: { strategy: sv.strategy, model: redactRoleModelsRecord(cfg.roleModels), humanKept: true } as Record<string, unknown>,
      };
      return { kind: "succeeded", verdict, writeSkipped: sv.writeSkipped, result: { ...base, outcome: null }, usage, evidence };
    }
    return { kind: "succeeded", writeSkipped: sv.writeSkipped, result: { ...base, outcome: null }, usage, evidence };
  }
  if (capture.rows.length !== 1) return failed("internal", `expected one captured verdict, got ${capture.rows.length}`, true, usage);
  const row = capture.rows[0]!;
  return { kind: "succeeded", verdict: row, result: { ...base, outcome: row.outcome, gated: row.outcome !== sv.outcome }, usage, evidence };
};

function stopped(e: JobStop, usage: Record<string, unknown> | undefined, evidence: Record<string, unknown> = {}): ExecOutcome {
  return e.why === "cancelled"
    ? { kind: "cancelled", usage: usage ?? mockUsage(), evidence, failure: { kind: "cancelled", executionStopped: true, message: "cancelled — execution stopped at a source-code request boundary; no result was recorded" } }
    : { kind: "failed", usage: usage ?? mockUsage(), evidence, failure: { kind: "lease_lost", retryable: true, message: "this worker lost its lease; it stopped and recorded nothing" } };
}

export interface WorkerOptions {
  workerId?: string; leaseMs?: number; pollMs?: number;
  /** Test seam: replaces the default executor. */
  execute?: Executor;
  log?: (msg: string) => void;
}

/** Execute one claimed job: heartbeat while running, then finalize under the lease (fenced). */
export async function runClaimedJob(job: Job, o: WorkerOptions & { workerId: string }): Promise<{ finalized: boolean; status?: Job["status"] }> {
  const leaseMs = o.leaseMs ?? DEFAULT_LEASE_MS;
  let leaseLost = false;
  const progress: Record<string, number | string> = { sourceRequests: 0 };
  const ctl: JobControl = {
    progress,
    async checkpoint() {
      if (leaseLost) throw new JobStop("lease_lost");
      const hb = await heartbeatJob(job, o.workerId, leaseMs, progress);
      if (!hb.ok) { leaseLost = true; throw new JobStop("lease_lost"); }
      if (hb.cancelRequested) throw new JobStop("cancelled");
    },
  };
  const timer = setInterval(() => {
    heartbeatJob(job, o.workerId, leaseMs, progress).then((hb) => { if (!hb.ok) leaseLost = true; }).catch(() => {});
  }, Math.max(1000, Math.floor(leaseMs / 3)));
  try {
    const out = await (o.execute ?? executeAssessment)(job, ctl);
    const fin = await finalizeJob(job, o.workerId, out);
    if (!fin.ok) { o.log?.(`job ${job.id} attempt ${job.attempt}: lease lost — result discarded`); return { finalized: false }; }
    return { finalized: true, status: fin.job.status };
  } catch (e) {
    const fin = await finalizeJob(job, o.workerId, { kind: "failed", usage: mockUsage(), evidence: {}, failure: { kind: "internal", retryable: true, message: e instanceof Error ? e.message : String(e) } });
    return { finalized: fin.ok, status: fin.ok ? fin.job.status : undefined };
  } finally {
    clearInterval(timer);
  }
}

/** One poll: recover expired leases, claim, run. */
export async function processOne(o: WorkerOptions & { workerId: string }) {
  const recovered = await recoverExpiredJobs();
  const job = await claimNextJob(o.workerId, o.leaseMs ?? DEFAULT_LEASE_MS);
  if (!job) return { recovered, ran: null };
  return { recovered, ran: { id: job.id, attempt: job.attempt, ...(await runClaimedJob(job, o)) } };
}

/** The long-running worker. stop(grace) stops claiming and waits up to `grace` for the current job;
 *  a job still running after that keeps its lease until expiry and is then recovered by any worker. */
export function startWorker(o: WorkerOptions = {}) {
  const workerId = o.workerId ?? `${hostname()}:${process.pid}:${randomUUID().slice(0, 8)}`;
  const log = o.log ?? ((m: string) => console.log(`[worker ${workerId}] ${m}`));
  let stopping = false, wake: (() => void) | undefined;
  let current: Promise<unknown> | undefined;
  const sleep = (ms: number) => new Promise<void>((r) => { wake = r; setTimeout(r, ms); });
  const done = (async () => {
    log(`started (${paidGuard ? "mock + paid providers, spend guard on" : "mock provider only"})`);
    while (!stopping) {
      try {
        const recovered = await recoverExpiredJobs();
        for (const r of recovered) log(`recovered job ${r.id} → ${r.to}`);
        const job = stopping ? null : await claimNextJob(workerId, o.leaseMs ?? DEFAULT_LEASE_MS);
        if (!job) { await sleep(o.pollMs ?? 1000); continue; }
        log(`claimed job ${job.id} (attempt ${job.attempt})`);
        current = runClaimedJob(job, { ...o, workerId, log });
        const r = await current as Awaited<ReturnType<typeof runClaimedJob>>;
        log(`job ${job.id} → ${r.status ?? "not finalized (lease lost)"}`);
      } catch (e) {
        log(`error: ${e instanceof Error ? e.message : e}`);
        await sleep(o.pollMs ?? 1000);
      } finally { current = undefined; }
    }
    log("stopped");
  })();
  return {
    workerId, done,
    async stop(graceMs = 30_000) {
      stopping = true; wake?.();
      if (current) await Promise.race([current, new Promise((r) => setTimeout(r, graceMs))]);
      await Promise.race([done, new Promise((r) => setTimeout(r, 1000))]);
    },
  };
}

export { getJob };
