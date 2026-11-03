/**
 * The analyst server: the ingestion API + workspace UI, with source evidence and analysis jobs
 * wired in (the adjudicator owns the GitLab evidence path and the runner, so the composition lives
 * here — ingestion does not depend on the adjudicator). Read-only towards GitLab and scanners: no
 * write-back.
 *
 *   AUTH_MODE=tokens ANALYST_TOKENS_FILE=… LLM_PROVIDER=mock bun run src/server.ts
 *   AUTH_MODE=dev LLM_PROVIDER=mock bun run src/server.ts      # local prototype only (loopback, no authentication)
 *
 * Analysis jobs are enabled only with LLM_PROVIDER=mock (no paid calls). The in-process worker
 * (concurrency 1) starts unless ANALYSIS_WORKER=off — then jobs stay queued until a worker runs
 * (`bun run src/cli.ts worker`). SIGINT/SIGTERM: stop claiming, wait for the current job (grace),
 * exit; an unfinished job is recovered from its expired lease on the next start.
 */
import { serve } from "@agentic-security-review/ingestion";
import { loadAuthConfig } from "@agentic-security-review/ingestion/auth";
import { makeSourceEvidenceProvider } from "./product/source-evidence.ts";
import { planAssessment, startWorker } from "./product/jobs.ts";

const mock = process.env.LLM_PROVIDER === "mock";
const workerOn = mock && process.env.ANALYSIS_WORKER !== "off";
if (!mock) console.log("[agentic-security-review] analysis jobs disabled: only offline mock execution is enabled (set LLM_PROVIDER=mock)");

serve({
  auth: loadAuthConfig(),
  sourceEvidence: makeSourceEvidenceProvider(),
  analysis: mock ? { provider: "mock", worker: workerOn, plan: (cls) => planAssessment(cls) } : undefined,
});

if (workerOn) {
  const w = startWorker({ pollMs: Number(process.env.ANALYSIS_POLL_MS ?? 1000) });
  const shutdown = async (sig: string) => {
    console.log(`[agentic-security-review] ${sig}: stopping the worker (grace 30 s)…`);
    await w.stop(30_000);
    process.exit(0);
  };
  process.on("SIGINT", () => void shutdown("SIGINT"));
  process.on("SIGTERM", () => void shutdown("SIGTERM"));
}
