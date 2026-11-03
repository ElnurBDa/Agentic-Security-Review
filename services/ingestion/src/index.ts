/**
 * Ingestion API (ElysiaJS) — Phase 1 and dashboards consume the Hypothesis Base here (design rule), and the
 * analyst workspace (docs/analyst-workflow.md) lives under /api.
 *
 * Every data route is authenticated and scoped to the principal's repositories (src/auth.ts); only
 * `/`, `/health` and `/swagger` are public. A finding outside the caller's repositories is 403 —
 * for its detail, evidence, hand-off and decisions alike.
 */
import { Elysia, t } from "elysia";
import { swagger } from "@elysiajs/swagger";
import { FortifySscAdapter } from "./adapters/fortify-ssc.ts";
import { FortifyFprAdapter } from "./adapters/fortify-fpr.ts";
import { SarifAdapter } from "./adapters/sarif.ts";
import { persistParsedScan } from "./pipeline/upsert.ts";
import { withRevision } from "./pipeline/revision.ts";
import { makeArtifactStore } from "./storage/artifact-store.ts";
import {
  ANALYST_OUTCOMES, DecisionError, REVIEW_FILTERS, RESOLUTIONS, findingDetail, findingRepository, findingsNeedingAdjudication,
  isStaleFinding, listFindings, listRepositories, recordAnalystDecision, repositoryPaths, summarizeFindings, summary,
  type AnalystOutcome, type ReviewFilter, type Resolution,
} from "./db/queries.ts";
import { authenticate, canAccessRepo, csrfViolation, CSRF_HEADER, hasAllRepos, hasRole, loadAuthConfig, repoScope, type AuthConfig, type Principal, type Role } from "./auth.ts";
import { buildWorkspace, handoffMarkdown, type SourceEvidenceProvider } from "./workspace.ts";
import { createJob, getJob, JobError, jobView, listJobs, requestCancel, retryJob, type Job } from "./db/jobs.ts";
import { jobStatus } from "./db/schema.ts";

const JOB_STATUSES = jobStatus.enumValues as readonly Job["status"][];
import type { FindingClass } from "./adapters/types.ts";

const dashboardHtml = await Bun.file(new URL("../public/dashboard.html", import.meta.url)).text();
/** Plain JS/CSS modules of the dashboard (no build step), served from public/ — allowlisted. */
const UI_MODULES: Record<string, string> = { "jobs.js": "text/javascript; charset=utf-8" };
const uiModule = Object.fromEntries(await Promise.all(Object.keys(UI_MODULES).map(async (f) =>
  [f, await Bun.file(new URL(`../public/${f}`, import.meta.url)).text()] as const)));

export interface AppOptions {
  auth: AuthConfig;
  /** Reads source code for a finding at a stated revision (wired by the adjudicator server). */
  sourceEvidence?: SourceEvidenceProvider;
  /** AI-assessment jobs (wired by the adjudicator server): the server-side execution plan for a
   *  finding class. Absent → the job routes answer 501. Clients cannot choose provider/model/endpoint. */
  analysis?: { provider: "mock"; worker: boolean; plan(findingClass: string): { config: Record<string, unknown>; limits: Record<string, unknown> } };
  /** Where the no-build analyst dashboard is served (default "/"; the control plane moves it to
   *  "/legacy" and serves the web app at "/"). */
  dashboardPath?: string;
  /** Mount the Swagger UI on this app (default true). A composing host that serves one Swagger for
   *  everything (the control plane) turns it off. */
  swagger?: boolean;
}

type Set = { status?: number | string };

/** Queue filters, shared by the list and the summary (one contract → consistent counts). */
const queueQuery = t.Object({ repo: t.Optional(t.String({ format: "uuid" })), class: t.Optional(t.String()), severity: t.Optional(t.String()), review: t.Optional(t.String()), tool: t.Optional(t.String()), q: t.Optional(t.String({ maxLength: 200 })), limit: t.Optional(t.Numeric()) });
const queueFilter = (q: { repo?: string; class?: string; severity?: string; review?: string; tool?: string; q?: string }) => ({
  repositoryId: q.repo, findingClass: q.class, severity: q.severity, review: q.review as ReviewFilter | undefined, tool: q.tool, q: q.q,
});
const deny = (set: Set, status: 401 | 403, error: string) => { set.status = status; return { error }; };

export function makeApp(opts: AppOptions) {
  /** null = allowed; otherwise the error body (status already set). */
  const guard = (p: Principal | null, set: Set, role: Role) =>
    !p ? deny(set, 401, "authentication required (Authorization: Bearer <token>)")
      : !hasRole(p, role) ? deny(set, 403, `role "${role}" required`) : null;
  const scopeOf = async (p: Principal) => repoScope(p, await repositoryPaths());
  /** Authorize access to one finding: 404 if absent, 403 if outside the principal's repositories. */
  const findingGuard = async (p: Principal, id: string, set: Set) => {
    if (!/^[0-9a-f-]{36}$/i.test(id)) { set.status = 404; return { error: "not found" }; }
    const repo = await findingRepository(id);
    if (!repo) { set.status = 404; return { error: "not found" }; }
    if (!canAccessRepo(p, repo.path)) return deny(set, 403, "no access to this repository");
    return null;
  };
  /** Authorize access to a job through its repository: 404 if absent, 403 outside the caller's scope. */
  const jobGuard = async (p: Principal, id: string, set: Set): Promise<Job | { error: string }> => {
    const j = /^[0-9a-f-]{36}$/i.test(id) ? await getJob(id) : null;
    if (!j) { set.status = 404; return { error: "not found" }; }
    const scope = await scopeOf(p);
    if (scope !== "all" && !scope.includes(j.repositoryId)) return deny(set, 403, "no access to this repository");
    return j;
  };
  const ingestGuard = (p: Principal | null, set: Set, repo: string) =>
    guard(p, set, "ingest") ?? (canAccessRepo(p!, repo) ? null : deny(set, 403, "no ingest access to this repository"));

  const app = new Elysia()
    .use(opts.swagger === false ? new Elysia() : swagger({ documentation: { info: { title: "Agentic Security Review — Ingestion", version: "0.2.0" }, tags: [] } }))
    .derive(({ headers }) => ({ principal: authenticate(opts.auth, headers.authorization, headers.cookie) }))
    // cookie-authenticated writes must carry the CSRF header (bearer / dev requests are unaffected)
    .onBeforeHandle(({ request, principal, headers, set }) => {
      if (csrfViolation(request.method, principal, headers)) { set.status = 403; return { error: `missing ${CSRF_HEADER} header on a cookie-authenticated request` }; }
    })
    .get(opts.dashboardPath ?? "/", () => new Response(dashboardHtml, { headers: { "content-type": "text/html; charset=utf-8", "x-content-type-options": "nosniff", "content-security-policy": "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'" } }))
    .get("/health", () => ({ status: "ok", service: "ingestion", phase: 0 }))
    .get("/ui/:file", ({ params, set }) => {
      const type = UI_MODULES[params.file];
      if (!type) { set.status = 404; return { error: "not found" }; }
      return new Response(uiModule[params.file], { headers: { "content-type": type, "x-content-type-options": "nosniff", "cache-control": "no-cache" } });
    })

    // ─── analyst workspace ──────────────────────────────────────────────────────
    .get("/api/me", ({ principal, set }) => {
      const g = guard(principal, set, "viewer"); if (g) return g;
      const p = principal!;
      return { id: p.id, name: p.name, roles: p.roles, repos: p.repos, mode: p.mode, canDecide: hasRole(p, "analyst"), canAdmin: hasRole(p, "admin"), sourceEvidence: !!opts.sourceEvidence,
        analysis: opts.analysis ? { enabled: true, provider: opts.analysis.provider, worker: opts.analysis.worker } : { enabled: false } };
    })
    .get("/api/repositories", async ({ principal, set }) => {
      const g = guard(principal, set, "viewer"); if (g) return g;
      return listRepositories(await scopeOf(principal!));
    })
    .get("/api/findings", async ({ principal, set, query }) => {
      const g = guard(principal, set, "viewer"); if (g) return g;
      if (query.review && !REVIEW_FILTERS.includes(query.review as ReviewFilter)) { set.status = 400; return { error: `review must be one of ${REVIEW_FILTERS.join(", ")}` }; }
      return listFindings({ ...queueFilter(query), repositoryIds: await scopeOf(principal!), limit: query.limit });
    }, { query: queueQuery })
    // Summary cards: the SAME filters and repository scope as /api/findings, aggregated in SQL.
    .get("/api/summary", async ({ principal, set, query }) => {
      const g = guard(principal, set, "viewer"); if (g) return g;
      if (query.review && !REVIEW_FILTERS.includes(query.review as ReviewFilter)) { set.status = 400; return { error: `review must be one of ${REVIEW_FILTERS.join(", ")}` }; }
      return summarizeFindings({ ...queueFilter(query), repositoryIds: await scopeOf(principal!) });
    }, { query: queueQuery })
    .get("/api/findings/:id", async ({ principal, set, params }) => {
      const g = guard(principal, set, "viewer") ?? await findingGuard(principal!, params.id, set); if (g) return g;
      const f = await findingDetail(params.id);
      if (!f) { set.status = 404; return { error: "not found" }; }
      return buildWorkspace(f, { stale: await isStaleFinding(params.id) });
    })
    .get("/api/findings/:id/source", async ({ principal, set, params }) => {
      const g = guard(principal, set, "viewer") ?? await findingGuard(principal!, params.id, set); if (g) return g;
      if (!opts.sourceEvidence) { set.status = 501; return { error: "source evidence is not configured on this server (run the adjudicator server: bun run serve)" }; }
      const ev = await opts.sourceEvidence(params.id);
      if (!ev) { set.status = 404; return { error: "not found" }; }
      return ev;
    })
    .post("/api/findings/:id/decision", async ({ principal, set, params, body }) => {
      const g = guard(principal, set, "analyst") ?? await findingGuard(principal!, params.id, set); if (g) return g;
      try {
        const row = await recordAnalystDecision({
          findingId: params.id, actorId: principal!.id, outcome: body.outcome as AnalystOutcome,
          resolution: (body.resolution ?? null) as Resolution | null, rationale: body.rationale,
          evidence: body.evidence, commitSha: body.commitSha ?? null, expectedCurrentId: body.expectedCurrentId,
        });
        return { ok: true, id: row.id, createdAt: row.createdAt };
      } catch (e) {
        if (e instanceof DecisionError) { set.status = e.status; return { error: e.message }; }
        throw e;
      }
    }, {
      body: t.Object({
        outcome: t.Union(ANALYST_OUTCOMES.map((o) => t.Literal(o))),
        resolution: t.Optional(t.Union([t.Null(), ...RESOLUTIONS.map((r) => t.Literal(r))])),
        rationale: t.String({ maxLength: 8000 }),
        evidence: t.Optional(t.Array(t.Object({ file: t.String({ maxLength: 500 }), line: t.Optional(t.Integer({ minimum: 1 })), note: t.Optional(t.String({ maxLength: 500 })) }), { maxItems: 20 })),
        commitSha: t.Optional(t.Union([t.Null(), t.String({ maxLength: 64 })])),
        expectedCurrentId: t.Optional(t.Union([t.Null(), t.String({ format: "uuid" })])),
      }),
    })
    // ─── analysis jobs ──────────────────────────────────────────────────────────
    .post("/api/findings/:id/assessments", async ({ principal, set, params, body, headers }) => {
      const g = guard(principal, set, "analyst") ?? await findingGuard(principal!, params.id, set); if (g) return g;
      if (!opts.analysis) { set.status = 501; return { error: "analysis jobs are not configured on this server (run the adjudicator server: bun run serve)" }; }
      const extra = Object.keys(body ?? {}).filter((k) => k !== "idempotencyKey");
      if (extra.length) { set.status = 400; return { error: `execution settings are chosen by the server — unexpected field(s): ${extra.join(", ")}` }; }
      const key = headers["idempotency-key"] ?? (body as { idempotencyKey?: string } | undefined)?.idempotencyKey;
      if (!key) { set.status = 400; return { error: "an Idempotency-Key header is required (one per deliberate request)" }; }
      const f = await findingDetail(params.id);
      if (!f) { set.status = 404; return { error: "not found" }; }
      const scans = [...f.observations].sort((a, b) => +new Date(b.observedAt) - +new Date(a.observedAt)).map((o) => o.scan);
      const plan = opts.analysis.plan(f.findingClass);
      try {
        const r = await createJob({
          findingId: f.id, repositoryId: f.repositoryId, actor: `user:${principal!.id}`, idempotencyKey: key,
          target: { repository: f.repository?.pathWithNamespace, findingClass: f.findingClass, scannedCommit: scans.find((s) => s?.commitSha)?.commitSha ?? null,
            scannedBranch: scans.find((s) => s?.branch)?.branch ?? null, evidence: "resolved at execution: the pinned scanned commit when recorded, else inferred / branch tip — reported on the job", requestedAt: new Date().toISOString() },
          config: plan.config, limits: plan.limits, maxAttempts: Number(plan.limits.maxAttempts ?? 2),
        });
        set.status = r.created ? 202 : 200;
        return { created: r.created, reason: r.reason ?? null, job: jobView(r.job) };
      } catch (e) {
        if (e instanceof JobError) { set.status = e.status; return { error: e.message }; }
        throw e;
      }
    }, { body: t.Optional(t.Record(t.String(), t.Unknown())) })
    .get("/api/findings/:id/jobs", async ({ principal, set, params }) => {
      const g = guard(principal, set, "viewer") ?? await findingGuard(principal!, params.id, set); if (g) return g;
      return (await listJobs({ repositoryIds: await scopeOf(principal!), findingId: params.id })).map(jobView);
    })
    .get("/api/jobs", async ({ principal, set, query }) => {
      const g = guard(principal, set, "viewer"); if (g) return g;
      const status = query.status as Job["status"] | undefined;
      if (status && !JOB_STATUSES.includes(status)) { set.status = 400; return { error: `status must be one of ${JOB_STATUSES.join(", ")}` }; }
      return (await listJobs({ repositoryIds: await scopeOf(principal!), status, limit: query.limit })).map(jobView);
    }, { query: t.Object({ status: t.Optional(t.String()), limit: t.Optional(t.Numeric()) }) })
    .get("/api/jobs/:id", async ({ principal, set, params }) => {
      const g = guard(principal, set, "viewer"); if (g) return g;
      const j = await jobGuard(principal!, params.id, set); if ("error" in j) return j;
      return jobView(j);
    })
    .post("/api/jobs/:id/cancel", async ({ principal, set, params }) => {
      const g = guard(principal, set, "analyst"); if (g) return g;
      const j = await jobGuard(principal!, params.id, set); if ("error" in j) return j;
      try { const r = await requestCancel(j.id, `user:${principal!.id}`); return { effect: r.effect, job: jobView(r.job) }; }
      catch (e) { if (e instanceof JobError) { set.status = e.status; return { error: e.message }; } throw e; }
    })
    .post("/api/jobs/:id/retry", async ({ principal, set, params, headers }) => {
      const g = guard(principal, set, "analyst"); if (g) return g;
      const j = await jobGuard(principal!, params.id, set); if ("error" in j) return j;
      const key = headers["idempotency-key"];
      if (!key) { set.status = 400; return { error: "an Idempotency-Key header is required" }; }
      try {
        const r = await retryJob(j.id, `user:${principal!.id}`, key);
        set.status = r.created ? 202 : 200;
        return { created: r.created, reason: r.reason ?? null, job: jobView(r.job) };
      } catch (e) { if (e instanceof JobError) { set.status = e.status; return { error: e.message }; } throw e; }
    })
    .get("/api/findings/:id/handoff", async ({ principal, set, params, query }) => {
      const g = guard(principal, set, "viewer") ?? await findingGuard(principal!, params.id, set); if (g) return g;
      const f = await findingDetail(params.id);
      if (!f) { set.status = 404; return { error: "not found" }; }
      const w = buildWorkspace(f, { stale: await isStaleFinding(params.id) });
      const md = handoffMarkdown(w, { generatedAt: new Date(), generatedBy: principal!.id });
      if (query.format === "json") return { markdown: md, workspace: w };
      return new Response(md, { headers: { "content-type": "text/markdown; charset=utf-8", "content-disposition": `attachment; filename="finding-${f.id}.md"` } });
    }, { query: t.Object({ format: t.Optional(t.String()) }) })

    // ─── Phase-0/1 read routes (now authenticated + scoped) ───────────────────────
    .get(
      "/findings",
      async ({ principal, set, query }) => {
        const g = guard(principal, set, "viewer"); if (g) return g;
        return listFindings({
          repositoryIds: await scopeOf(principal!), findingClass: query.class, severity: query.severity,
          limit: query.limit ? Number(query.limit) : undefined,
        });
      },
      {
        query: t.Object({
          class: t.Optional(t.String()),
          severity: t.Optional(t.String()),
          limit: t.Optional(t.Numeric()),
        }),
      },
    )

    // Finding detail — observations, traces, verdicts (what Phase 1 adjudicates).
    .get("/findings/:id", async ({ principal, params, set }) => {
      const g = guard(principal, set, "viewer") ?? await findingGuard(principal!, params.id, set); if (g) return g;
      const f = await findingDetail(params.id);
      if (!f) { set.status = 404; return { error: "not found" }; }
      return f;
    })

    // The Phase-1 work queue: findings with no verdict yet. Unscoped principals only, or one granted repo.
    .get(
      "/queue",
      async ({ principal, set, query }) => {
        const g = guard(principal, set, "viewer"); if (g) return g;
        const scope = await scopeOf(principal!);
        if (scope !== "all" && !(query.repo && scope.includes(query.repo))) return deny(set, 403, "pass ?repo=<id> of a repository you can access");
        return findingsNeedingAdjudication({
          repositoryId: query.repo,
          findingClass: query.class as "sast" | "sca" | undefined,
          limit: query.limit ? Number(query.limit) : undefined,
        });
      },
      { query: t.Object({ repo: t.Optional(t.String()), class: t.Optional(t.String()), limit: t.Optional(t.Numeric()) }) },
    )

    // Phase-0 summary ("class/severity" → n) — counts only the caller's repositories.
    .get("/summary", async ({ principal, set }) => {
      const g = guard(principal, set, "viewer"); if (g) return g;
      return summary(await scopeOf(principal!));
    })

    // CI push: upload a SARIF artifact after a scan (design rule). Body = raw SARIF bytes.
    // commit/branch = $CI_COMMIT_SHA / $CI_COMMIT_REF_NAME → Phase 1 pins evidence to the scanned commit.
    .post("/ingest/sarif", async ({ principal, request, query, set }) => {
      const g = ingestGuard(principal, set, query.repo); if (g) return g;
      const bytes = new Uint8Array(await request.arrayBuffer());
      const parsed = await new SarifAdapter().parseFile(bytes, {
        repoName: query.repo, filename: query.filename ?? "upload.sarif",
        findingClass: query.class as FindingClass | undefined,
      });
      let ps;
      try { ps = withRevision(parsed, query); } catch (e) { set.status = 400; return { ok: false, error: (e as Error).message }; }
      return { ok: true, ...(await persistParsedScan(ps, makeArtifactStore())) };
    }, { query: t.Object({ repo: t.String(), class: t.Optional(t.String()), filename: t.Optional(t.String()), commit: t.Optional(t.String()), branch: t.Optional(t.String()) }) })

    // CI push: upload a Fortify .fpr after a scan (design rule). Body = raw FPR bytes.
    .post("/ingest/fpr", async ({ principal, request, query, set }) => {
      const g = ingestGuard(principal, set, query.repo); if (g) return g;
      const bytes = new Uint8Array(await request.arrayBuffer());
      const parsed = await new FortifyFprAdapter().parseFile(bytes, {
        repoName: query.repo, filename: query.filename ?? "upload.fpr",
      });
      let ps;
      try { ps = withRevision(parsed, query); } catch (e) { set.status = 400; return { ok: false, error: (e as Error).message }; }
      return { ok: true, ...(await persistParsedScan(ps, makeArtifactStore())) };
    }, { query: t.Object({ repo: t.String(), filename: t.Optional(t.String()), commit: t.Optional(t.String()), branch: t.Optional(t.String()) }) })

    // Trigger an SSC pull for specific project versions (design rule). Writes any repository → needs a "*" ingest grant.
    .post(
      "/ingest/ssc",
      async ({ principal, body, set }) => {
        const g = guard(principal, set, "ingest") ?? (hasAllRepos(principal!) ? null : deny(set, 403, "SSC pull writes any repository — needs a \"*\" ingest grant")); if (g) return g;
        const token = process.env.SSC_TOKEN;
        if (!token || !process.env.SSC_URL) return { ok: false, error: "SSC_URL and SSC_TOKEN must be set" };
        const adapter = new FortifySscAdapter({
          config: {
            baseUrl: process.env.SSC_URL,
            token,
            rejectUnauthorized: (process.env.SSC_TLS_REJECT_UNAUTHORIZED ?? "true") !== "false",
          },
          projectVersionIds: body.projectVersionIds,
          enrichDetails: body.enrich ?? false,
        });
        const scans = await adapter.parseApi();
        const results = [];
        for (const s of scans) results.push(await persistParsedScan(s));
        return { ok: true, scans: results.length, results };
      },
      {
        body: t.Object({
          projectVersionIds: t.Array(t.Number()),
          enrich: t.Optional(t.Boolean()),
        }),
      },
    );
  return app;
}

/** Start the server. AUTH_MODE=dev binds to loopback only. */
export function serve(opts: AppOptions) {
  const port = Number(process.env.PORT ?? 3000);
  const hostname = opts.auth.mode === "dev" ? "127.0.0.1" : (process.env.HOST ?? "0.0.0.0");
  makeApp(opts).listen({ port, hostname });
  console.log(`[agentic-security-review] listening on http://${hostname}:${port}  (docs: /swagger)  auth=${opts.auth.mode}${opts.auth.mode === "dev" ? " — LOCAL PROTOTYPE, NO AUTHENTICATION" : ""}  source-evidence=${opts.sourceEvidence ? "on" : "off"}`);
}

if (import.meta.main) serve({ auth: loadAuthConfig() });

export type App = ReturnType<typeof makeApp>;
