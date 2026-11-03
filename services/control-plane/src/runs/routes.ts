/** /api/runs — plan/estimate, launch, live status, per-job table, cancel, retry, compare; transcripts. */
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { resolve, sep } from "node:path";
import { Elysia, t } from "elysia";
import { getJob } from "@agentic-security-review/ingestion/jobs";
import { RUN_MODES, type RunMode } from "@agentic-security-review/domain";
import { audit } from "../audit.ts";
import type { Deps } from "../deps.ts";
import { actorOf, deny, guard, isUuid, scopeOf, withAuth, type SetStatus } from "../http/context.ts";
import { toFilter, HypothesisQuery } from "../hypotheses/routes.ts";
import { compareRuns, createRun, deleteRun, getRun, listRuns, planRun, requestRunCancel, rerunRun, retryFailed, RunError, runJobs, runTotals, runVisible, type RunRequest } from "./service.ts";
import { PlaybookError } from "../playbooks/service.ts";

const fail = (set: SetStatus, e: unknown) => {
  if (e instanceof RunError || e instanceof PlaybookError) return deny(set, e.status, e.message);
  if (e instanceof Error && /unavailable .* offline mock execution is not enabled/.test(e.message)) return deny(set, 422, e.message);
  throw e;
};

const RunBody = t.Object({
  name: t.Optional(t.String({ maxLength: 160 })),
  mode: t.UnionEnum(RUN_MODES),
  scope: t.Object({
    findingIds: t.Optional(t.Array(t.String({ format: "uuid" }), { maxItems: 5000 })),
    filter: t.Optional(t.Omit(HypothesisQuery, ["sort", "offset", "limit"])),
    includeDecided: t.Optional(t.Boolean()),
    description: t.Optional(t.String({ maxLength: 300 })),
    benchmarkSize: t.Optional(t.Integer({ minimum: 5, maximum: 500 })),
  }),
  route: t.Object({ playbookKey: t.Optional(t.String({ maxLength: 40 })), strategy: t.Optional(t.String({ maxLength: 80 })), model: t.Optional(t.String({ maxLength: 80 })) }),
  budget: t.Optional(t.Object({ maxTokens: t.Optional(t.Integer({ minimum: 1000 })) })),
  runConfig: t.Optional(t.Object({ rounds: t.Optional(t.Integer({ minimum: 1, maximum: 6 })), panelK: t.Optional(t.Integer({ minimum: 1, maximum: 9 })), samples: t.Optional(t.Integer({ minimum: 1, maximum: 15 })) })),
});

async function toRequest(body: typeof RunBody.static, scope: string[] | "all"): Promise<RunRequest | { error: string }> {
  let filter: RunRequest["scope"]["filter"];
  if (body.scope.filter) {
    const f = toFilter(body.scope.filter, scope);
    if ("error" in f) return f;
    const { repositoryIds: _r, ...rest } = f;
    filter = rest;
  }
  return { ...body, mode: body.mode as RunMode, scope: { ...body.scope, filter } };
}

export function runRoutes(deps: Deps) {
  const transcriptRoot = resolve("./data/transcripts");
  return new Elysia({ prefix: "/api" }).use(withAuth(deps.config.auth))
    .post("/runs/plan", async ({ principal, set, body }) => {
      const g = guard(principal, set, "viewer"); if (g) return g;
      const scope = await scopeOf(principal!);
      const req = await toRequest(body, scope);
      if ("error" in req) return deny(set, 400, req.error);
      try { return (await planRun(req, scope, deps.config)).plan; } catch (e) { return fail(set, e); }
    }, { body: RunBody })
    .post("/runs", async ({ principal, set, body }) => {
      const g = guard(principal, set, "analyst"); if (g) return g;
      const scope = await scopeOf(principal!);
      const req = await toRequest(body, scope);
      if ("error" in req) return deny(set, 400, req.error);
      try {
        const r = await createRun(req, scope, deps.config, actorOf(principal!));
        await audit(actorOf(principal!), "run.create", "run", r.run.id, { mode: req.mode, findings: r.plan.findings, route: r.plan.route.playbookKey ?? r.plan.route.strategy, model: r.plan.model });
        set.status = 201;
        return { run: r.run, plan: r.plan, enqueued: r.enqueued };
      } catch (e) { return fail(set, e); }
    }, { body: RunBody })
    .get("/runs", async ({ principal, set, query }) => {
      const g = guard(principal, set, "viewer"); if (g) return g;
      return listRuns(await scopeOf(principal!), { status: query.status, limit: query.limit });
    }, { query: t.Object({ status: t.Optional(t.String()), limit: t.Optional(t.Numeric({ minimum: 1, maximum: 200 })) }) })
    .get("/runs/compare", async ({ principal, set, query }) => {
      const g = guard(principal, set, "viewer"); if (g) return g;
      if (!isUuid(query.a) || !isUuid(query.b)) return deny(set, 400, "a and b must be run ids");
      return compareRuns(query.a, query.b, await scopeOf(principal!));
    }, { query: t.Object({ a: t.String(), b: t.String() }) })
    .get("/runs/:id", async ({ principal, set, params }) => {
      const g = guard(principal, set, "viewer"); if (g) return g;
      if (!isUuid(params.id)) return deny(set, 404, "not found");
      try {
        const run = await getRun(params.id);
        if (!(await runVisible(run.id, await scopeOf(principal!)))) return deny(set, 403, "no access to this run's repositories");
        return { run, totals: await runTotals(run.id) };
      } catch (e) { return fail(set, e); }
    })
    .get("/runs/:id/jobs", async ({ principal, set, params, query }) => {
      const g = guard(principal, set, "viewer"); if (g) return g;
      if (!isUuid(params.id)) return deny(set, 404, "not found");
      return runJobs(params.id, await scopeOf(principal!), { status: query.status, offset: query.offset, limit: query.limit });
    }, { query: t.Object({ status: t.Optional(t.String()), offset: t.Optional(t.Numeric({ minimum: 0 })), limit: t.Optional(t.Numeric({ minimum: 1, maximum: 500 })) }) })
    .post("/runs/:id/cancel", async ({ principal, set, params }) => {
      const g = guard(principal, set, "analyst"); if (g) return g;
      if (!isUuid(params.id)) return deny(set, 404, "not found");
      try {
        if (!(await runVisible(params.id, await scopeOf(principal!)))) return deny(set, 403, "no access to this run");
        await requestRunCancel(params.id, actorOf(principal!));
        await audit(actorOf(principal!), "run.cancel", "run", params.id);
        return { ok: true };
      } catch (e) { return fail(set, e); }
    })
    .post("/runs/:id/retry-failed", async ({ principal, set, params }) => {
      const g = guard(principal, set, "analyst"); if (g) return g;
      if (!isUuid(params.id)) return deny(set, 404, "not found");
      try {
        if (!(await runVisible(params.id, await scopeOf(principal!)))) return deny(set, 403, "no access to this run");
        const n = await retryFailed(params.id, actorOf(principal!));
        await audit(actorOf(principal!), "run.retry", "run", params.id, { jobs: n });
        return { requeued: n };
      } catch (e) { return fail(set, e); }
    })
    .post("/runs/:id/rerun", async ({ principal, set, params }) => {
      const g = guard(principal, set, "analyst"); if (g) return g;
      if (!isUuid(params.id)) return deny(set, 404, "not found");
      try {
        const scope = await scopeOf(principal!);
        if (!(await runVisible(params.id, scope))) return deny(set, 403, "no access to this run");
        const r = await rerunRun(params.id, scope, deps.config, actorOf(principal!));
        await audit(actorOf(principal!), "run.rerun", "run", r.run.id, { from: params.id, findings: r.plan.findings });
        set.status = 201;
        return { run: r.run, plan: r.plan, enqueued: r.enqueued };
      } catch (e) { return fail(set, e); }
    })
    .delete("/runs/:id", async ({ principal, set, params }) => {
      const g = guard(principal, set, "admin"); if (g) return g;
      if (!isUuid(params.id)) return deny(set, 404, "not found");
      try {
        if (!(await runVisible(params.id, await scopeOf(principal!)))) return deny(set, 403, "no access to this run");
        await deleteRun(params.id);
        await audit(actorOf(principal!), "run.delete", "run", params.id);
        return { ok: true };
      } catch (e) { return fail(set, e); }
    })
    // the multi-agent conversation of one job (server-side file; path confined to the transcript root)
    .get("/jobs/:id/transcript", async ({ principal, set, params }) => {
      const g = guard(principal, set, "viewer"); if (g) return g;
      if (!isUuid(params.id)) return deny(set, 404, "not found");
      const job = await getJob(params.id);
      if (!job) return deny(set, 404, "not found");
      const scope = await scopeOf(principal!);
      if (scope !== "all" && !scope.includes(job.repositoryId)) return deny(set, 403, "no access to this repository");
      const ref = String((job.result as { transcriptRef?: string }).transcriptRef ?? "");
      if (!ref.startsWith("file://")) return deny(set, 404, "no transcript recorded for this job");
      const path = resolve(fileURLToPath(ref));
      if (!path.startsWith(transcriptRoot + sep)) return deny(set, 404, "transcript outside the transcript store");
      try { return { jobId: job.id, strategy: (job.config as { strategy?: string }).strategy, model: (job.config as { model?: string }).model, ...(JSON.parse(await readFile(path, "utf8")) as Record<string, unknown>) }; }
      catch { return deny(set, 404, "the transcript file is no longer available on this server"); }
    });
}
