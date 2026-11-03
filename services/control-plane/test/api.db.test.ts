/**
 * The control plane through HTTP (app.handle — no socket) on PGlite: auth + scoping, connectors
 * (write-only secrets, CI push tokens), Hypothesis Base, validation runs end-to-end through the real
 * worker + frozen runner, disposition + review (shadow / live gates), composed strategies (benchmark
 * gate), live events.
 */
import { beforeAll, describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { eq } from "drizzle-orm";
import { db, schema } from "@agentic-security-review/ingestion/db";
import { persistParsedScan } from "@agentic-security-review/ingestion/pipeline";
import { patchRepositoryMetadata } from "@agentic-security-review/ingestion/queries";
import { demoProjectId, demoScans } from "@agentic-security-review/adjudicator/demo";
import { processOne } from "@agentic-security-review/adjudicator/jobs";
import { linear, templateOf } from "@agentic-security-review/strategy-graph";
import { CSRF_HEADER, SESSION_COOKIE } from "@agentic-security-review/ingestion/auth";
import { coordinateRuns, disposePending } from "../src/runs/coordinator.ts";
import { makeTestPlane, testAuth, TOK } from "./helpers.ts";

const A = "demo/payments-api", B = "demo/customer-portal";
let plane: Awaited<ReturnType<typeof makeTestPlane>>;
let repoA = "", repoB = "";

async function drain() {
  for (let i = 0; i < 1000; i++) { const r = await processOne({ workerId: "test", leaseMs: 30_000 }); if (!r.ran) break; }
  await coordinateRuns();
  await disposePending(plane.deps.secrets, 1000);
}

beforeAll(async () => {
  for (const s of demoScans().filter((s) => [A, B].includes(s.repository.pathWithNamespace))) await persistParsedScan(s);
  for (const p of [A, B]) await patchRepositoryMetadata(p, { fixture: true, demo: true, gitlabProjectId: demoProjectId(p.split("/")[1]!) });
  const repos = await db.select().from(schema.repository);
  repoA = repos.find((r) => r.pathWithNamespace === A)!.id; repoB = repos.find((r) => r.pathWithNamespace === B)!.id;
  plane = await makeTestPlane(testAuth({ alice: [A], vic: [A] }));
}, 120_000);

describe("auth", () => {
  test("anonymous → 401, viewer sees meta, session endpoint never 401s", async () => {
    expect((await plane.call("GET", "/api/meta")).status).toBe(401);
    const m = await plane.call("GET", "/api/meta", { token: TOK.vic });
    expect(m.status).toBe(200);
    expect(m.json.principal).toMatchObject({ id: "vic", canAnalyze: false, canAdmin: false });
    expect(m.json.capabilities).toMatchObject({ mockExecution: true, paidProviders: false, secrets: true });
    expect(m.json.models.find((x: any) => x.id === "gpt-oss-120b").available).toBe(false);
    expect((await plane.call("GET", "/auth/session")).json).toMatchObject({ authenticated: false, tokenLogin: true });
  });
  test("token → session cookie; cookie writes need the CSRF header", async () => {
    const login = await plane.call("POST", "/auth/token", { body: { token: TOK.alice } });
    expect(login.status).toBe(200);
    const cookie = login.headers.get("set-cookie")!.split(";")[0]!;
    expect(cookie.startsWith(`${SESSION_COOKIE}=`)).toBe(true);
    expect((await plane.call("GET", "/auth/session", { headers: { cookie } })).json.principal.id).toBe("alice");
    const body = { graph: linear([{ kind: "classify" }]) };
    expect((await plane.call("POST", "/api/strategies/validate", { headers: { cookie }, body })).status).toBe(403);
    expect((await plane.call("POST", "/api/strategies/validate", { headers: { cookie, [CSRF_HEADER]: "1" }, body })).status).toBe(200);
    expect((await plane.call("POST", "/auth/token", { body: { token: TOK.ci } })).status).toBe(401); // ingest-only tokens get no browser session
  });
});

describe("connectors", () => {
  let sarifId = "", ingestToken = "";
  test("catalog for viewers; writes for admins only", async () => {
    const cat = await plane.call("GET", "/api/connectors/catalog", { token: TOK.vic });
    expect(cat.json.definitions.map((d: any) => d.key)).toEqual(expect.arrayContaining(["fortify-ssc", "sonatype-iq", "sarif", "agentic-reviewer", "checkmarx-one"]));
    expect((await plane.call("POST", "/api/connectors", { token: TOK.alice, body: { definitionKey: "sarif", name: "Analyst attempt", config: {} } })).status).toBe(403);
    expect((await plane.call("POST", "/api/connectors", { token: TOK.admin, body: { definitionKey: "checkmarx-one", name: "cx", config: {} } })).status).toBe(422);
  });
  test("secrets are write-only (hint only), never returned", async () => {
    const r = await plane.call("POST", "/api/connectors", { token: TOK.admin, body: { definitionKey: "fortify-ssc", name: "SSC test", config: { baseUrl: "https://ssc.invalid/api/v1" }, secrets: { token: "super-secret-token-9876" } } });
    expect(r.status).toBe(201);
    expect(JSON.stringify(r.json)).not.toContain("super-secret-token");
    expect(r.json.connector.secrets).toEqual([expect.objectContaining({ field: "token", set: true, hint: "••••" })]);
    expect((await plane.call("POST", "/api/connectors", { token: TOK.admin, body: { definitionKey: "fortify-ssc", name: "no token", config: { baseUrl: "https://x.invalid" } } })).status).toBe(400);
    const [row] = await db.select().from(schema.connectorSecret).where(eq(schema.connectorSecret.connectorId, r.json.connector.id));
    expect(row!.ciphertext).not.toContain("super-secret");
  });
  test("a push connector gets a one-time CI token and a snippet; CI pushes SARIF with it", async () => {
    const r = await plane.call("POST", "/api/connectors", { token: TOK.admin, body: { definitionKey: "sarif", name: "Semgrep CI test", config: { tool: "semgrep" }, repoGrants: ["team-ci/*"] } });
    expect(r.status).toBe(201);
    sarifId = r.json.connector.id; ingestToken = r.json.ingestToken;
    expect(ingestToken).toMatch(/^asast_ci_/);
    expect(r.json.ciSnippet).toContain(`/api/connectors/${sarifId}/ingest`);
    expect(JSON.stringify((await plane.call("GET", `/api/connectors/${sarifId}`, { token: TOK.admin })).json)).not.toContain(ingestToken);
    const sarif = readFileSync(new URL("./fixtures/semgrep.sarif", import.meta.url));
    const push = (token: string, repo: string) => plane.call("POST", `/api/connectors/${sarifId}/ingest?repo=${encodeURIComponent(repo)}&commit=abc1234`, { token, raw: sarif, headers: { "content-type": "application/sarif+json" } });
    expect((await push("asast_ci_wrong", "team-ci/hooks")).status).toBe(403);
    expect((await push(ingestToken, "other/repo")).status).toBe(403);
    const ok = await push(ingestToken, "team-ci/hooks");
    expect(ok.status).toBe(201);
    expect(ok.json).toMatchObject({ ok: true, findings: 1, observations: 1 });
    const detail = await plane.call("GET", `/api/connectors/${sarifId}`, { token: TOK.admin });
    expect(detail.json.connector.status).toBe("healthy");
    expect(detail.json.syncs[0]).toMatchObject({ trigger: "push", status: "succeeded" });
  });
  test("agentic (Phase-2) hypotheses push validates the contract", async () => {
    const r = await plane.call("POST", "/api/connectors", { token: TOK.admin, body: { definitionKey: "agentic-reviewer", name: "Reviewer test", config: { agentName: "authz-specialist" } } });
    const push = (body: unknown) => plane.call("POST", `/api/connectors/${r.json.connector.id}/ingest?repo=team-ci/hooks`, { token: r.json.ingestToken, raw: JSON.stringify(body), headers: { "content-type": "application/json" } });
    expect((await push({ agent: { name: "authz-specialist" }, hypotheses: [{ id: "h1", title: "Missing authorization", severity: "nope", file: "a.py" }] })).status).toBe(422);
    const ok = await push({ agent: { name: "authz-specialist", model: "gpt-oss-120b" }, hypotheses: [{ id: "h1", title: "Missing authorization check on /admin/export", category: "Missing Authorization", cwe: "CWE-862", severity: "high", file: "app/admin.py", line: 40, snippet: "def export():", trace: [{ role: "source", file: "app/admin.py", line: 38 }, { role: "sink", file: "app/admin.py", line: 40 }] }] });
    expect(ok.status).toBe(201);
    const tools = (await plane.call("GET", "/api/hypotheses/facets", { token: TOK.admin })).json.tools.map((t: any) => t.value);
    expect(tools).toContain("agentic:authz-specialist");
  });
});

describe("Hypothesis Base", () => {
  test("lists only the caller's repositories; facets agree with the list", async () => {
    const all = await plane.call("GET", "/api/hypotheses?limit=200", { token: TOK.admin });
    const mine = await plane.call("GET", "/api/hypotheses?limit=200", { token: TOK.alice });
    expect(all.json.total).toBeGreaterThan(mine.json.total);
    expect(new Set(mine.json.items.map((i: any) => i.repository))).toEqual(new Set([A]));
    const facets = await plane.call("GET", "/api/hypotheses/facets", { token: TOK.alice });
    expect(facets.json.severity.reduce((a: number, s: any) => a + s.count, 0)).toBe(mine.json.total);
    const high = await plane.call("GET", "/api/hypotheses?severities=high&review=unreviewed", { token: TOK.alice });
    expect(high.json.items.every((i: any) => i.severity === "high" && i.reviewStatus === "unreviewed")).toBe(true);
    expect((await plane.call("GET", "/api/hypotheses?review=bogus", { token: TOK.alice })).status).toBe(400);
  });
  test("another repository's activity is 403", async () => {
    const other = (await plane.call("GET", "/api/hypotheses?limit=1&repos=" + repoB, { token: TOK.admin })).json.items[0];
    expect((await plane.call("GET", `/api/hypotheses/${other.id}/activity`, { token: TOK.alice })).status).toBe(403);
  });
});

describe("validation runs → disposition → review", () => {
  let runId = "";
  test("plan routes by the default policy playbook and substitutes the mock openly", async () => {
    const plan = await plane.call("POST", "/api/runs/plan", { token: TOK.vic, body: { mode: "production", scope: { filter: { review: "unreviewed" } }, route: {} } });
    expect(plan.status).toBe(200);
    expect(plan.json.route.playbookKey).toBe("default-playbook");
    expect(plan.json.model).toMatchObject({ requested: "gpt-oss-120b", executed: "mock", substituted: true });
    expect(plan.json.byStrategy.map((s: any) => s.strategy)).toEqual(expect.arrayContaining(["e1-panel", "c1-tiered"]));
  });
  test("viewers cannot launch; analysts can, within their scope", async () => {
    const body = { mode: "production", scope: { filter: { review: "unreviewed", severities: "high,medium" } }, route: {} };
    expect((await plane.call("POST", "/api/runs", { token: TOK.vic, body })).status).toBe(403);
    const r = await plane.call("POST", "/api/runs", { token: TOK.alice, body });
    expect(r.status).toBe(201);
    runId = r.json.run.id;
    expect(r.json.enqueued).toBeGreaterThan(5);
    const jobs = await db.select().from(schema.analysisJob).where(eq(schema.analysisJob.runId, runId));
    expect(jobs.every((j) => j.repositoryId === repoA && (j.config as any).provider === "mock")).toBe(true);
    // a second run over the same findings skips the active ones
    const again = await plane.call("POST", "/api/runs/plan", { token: TOK.alice, body });
    expect(again.json.skipped.activeJob).toBe(r.json.enqueued);
  });
  test("the worker executes the run; the coordinator completes it and applies the policy", async () => {
    await drain();
    const run = await plane.call("GET", `/api/runs/${runId}`, { token: TOK.alice });
    expect(run.json.run.status).toBe("completed");
    expect(run.json.totals.done).toBe(run.json.totals.total);
    expect(Object.keys(run.json.totals.outcomes).length).toBeGreaterThan(1);
    const jobs = await plane.call("GET", `/api/runs/${runId}/jobs?limit=500`, { token: TOK.alice });
    expect(jobs.json.items.length).toBe(run.json.totals.total);
    expect(JSON.stringify(jobs.json)).not.toContain("file://"); // no worker-local paths over the API
    const debated = jobs.json.items.find((j: any) => j.strategy === "e1-panel");
    const t = await plane.call("GET", `/api/jobs/${debated.id}/transcript`, { token: TOK.alice });
    expect(t.status).toBe(200);
    expect(t.json.steps.map((s: any) => s.role)).toEqual(expect.arrayContaining(["ah", "av-anti", "judge"]));
    expect(JSON.stringify(t.json)).not.toContain("file://");
    expect((await plane.call("GET", `/api/runs/${runId}`, { token: TOK.admin })).status).toBe(200);
  }, 15_000);
  test("review: approvals in shadow mode record, never write; live needs confirmation, kill-switch release and an admin", async () => {
    const q = await plane.call("GET", "/api/review/queue?kind=approval", { token: TOK.alice });
    expect(q.status).toBe(200);
    const pending = q.json.filter((x: any) => x.action.state === "awaiting_approval");
    expect(pending.length).toBeGreaterThan(0);
    const id = pending[0].action.id;
    expect((await plane.call("POST", `/api/review/actions/${id}/approve`, { token: TOK.vic, body: {} })).status).toBe(403);
    const ok = await plane.call("POST", `/api/review/actions/${id}/approve`, { token: TOK.alice, body: { note: "checked the code" } });
    expect(ok.json.state).toBe("approved");
    expect(ok.json.result.dryRun).toBe(true);
    expect((await plane.call("POST", "/api/disposition/mode", { token: TOK.admin, body: { mode: "live" } })).status).toBe(400);
    expect((await plane.call("POST", "/api/disposition/mode", { token: TOK.alice, body: { mode: "live", confirm: "ENABLE LIVE WRITE-BACK" } })).status).toBe(403);
    expect((await plane.call("POST", "/api/disposition/mode", { token: TOK.admin, body: { mode: "live", confirm: "ENABLE LIVE WRITE-BACK" } })).json.mode).toBe("live");
    const pol = await plane.call("GET", "/api/disposition/policy", { token: TOK.vic });
    expect(pol.json).toMatchObject({ killSwitch: true, effectiveLive: false });
    await plane.call("POST", "/api/disposition/kill-switch", { token: TOK.admin, body: { engaged: false } });
    const next = pending[1]?.action.id;
    if (next) expect((await plane.call("POST", `/api/review/actions/${next}/approve`, { token: TOK.alice, body: {} })).status).toBe(403);
    // back to safe defaults
    await plane.call("POST", "/api/disposition/kill-switch", { token: TOK.admin, body: { engaged: true } });
    await plane.call("POST", "/api/disposition/mode", { token: TOK.admin, body: { mode: "shadow" } });
    const audit = await plane.call("GET", "/api/audit", { token: TOK.admin });
    expect(audit.json.map((a: any) => a.action)).toEqual(expect.arrayContaining(["run.create", "review.approve", "disposition.mode", "disposition.kill-switch.release"]));
  });
  test("dashboard aggregates are scoped and consistent", async () => {
    const ov = await plane.call("GET", "/api/dashboard/overview", { token: TOK.alice });
    const list = await plane.call("GET", "/api/hypotheses?limit=1", { token: TOK.alice });
    expect(ov.json.findings.total).toBe(list.json.total);
    expect(ov.json.jobs.done24h).toBeGreaterThan(0);
    const bm = await plane.call("GET", "/api/dashboard/benchmarks", { token: TOK.alice });
    expect(Array.isArray(bm.json)).toBe(true);
    expect(bm.json.some((b: any) => b.source === "archive")).toBe(false);
    const ts = await plane.call("GET", "/api/dashboard/timeseries?days=7", { token: TOK.alice });
    expect(ts.json.length).toBe(7);
    for (const p of ["disposition", "repositories", "strategies", "agreement", "activity"]) expect((await plane.call("GET", `/api/dashboard/${p}`, { token: TOK.alice })).status).toBe(200);
    const repos = (await plane.call("GET", "/api/dashboard/repositories", { token: TOK.alice })).json;
    expect(repos.map((r: any) => r.path)).toEqual([A]);
  });
});

describe("composed strategies (benchmark gate)", () => {
  let key = "";
  test("invalid graphs are refused; drafts cannot write production verdicts", async () => {
    expect((await plane.call("POST", "/api/strategies", { token: TOK.alice, body: { name: "Broken", graph: { schemaVersion: 1, nodes: [], edges: [] } } })).status).toBe(422);
    const r = await plane.call("POST", "/api/strategies", { token: TOK.alice, body: { name: "Tiered to NOW", graph: templateOf("c1-tiered") } });
    expect(r.status).toBe(201);
    key = r.json.key;
    expect(key).toBe("graph:tiered-to-now");
    const prod = await plane.call("POST", "/api/runs", { token: TOK.alice, body: { mode: "production", scope: { filter: { review: "unreviewed" } }, route: { strategy: key } } });
    expect(prod.status).toBe(409);
    expect((await plane.call("POST", `/api/strategies/${encodeURIComponent(key)}/promote`, { token: TOK.admin })).status).toBe(409);
  });
  test("a benchmark run on the labelled FP set records the gate; only admins promote", async () => {
    const b = await plane.call("POST", `/api/strategies/${encodeURIComponent(key)}/benchmark`, { token: TOK.alice, body: { sampleSize: 10 } });
    expect(b.status).toBe(202);
    expect(b.json.run.mode).toBe("benchmark");
    expect((await plane.call("GET", `/api/strategies/${encodeURIComponent(key)}`, { token: TOK.alice })).json.status).toBe("benchmarking");
    await drain();
    const d = await plane.call("GET", `/api/strategies/${encodeURIComponent(key)}`, { token: TOK.alice });
    expect(d.json.status).toBe("draft");
    expect(d.json.benchmark).toMatchObject({ batchLabel: expect.stringMatching(/^run-/), thresholds: expect.any(Object) });
    expect(typeof d.json.benchmark.passed).toBe("boolean");
    expect((await plane.call("POST", `/api/strategies/${encodeURIComponent(key)}/promote`, { token: TOK.alice })).status).toBe(403);
    // the benchmark never touched production verdicts
    const prodVerdicts = await db.select().from(schema.analysisJob).where(eq(schema.analysisJob.runId, b.json.run.id));
    expect(prodVerdicts.every((j) => j.resultVerdictId === null)).toBe(true);
    const snap = (await plane.call("GET", "/api/dashboard/benchmarks", { token: TOK.alice })).json.find((s: any) => s.runId === b.json.run.id);
    expect(snap.source).toBe("live");
  });
});

test("SSE: first frame is resync; the stream is scoped", async () => {
  const res = await plane.app.handle(new Request("http://local/api/events", { headers: { authorization: `Bearer ${TOK.alice}` } }));
  expect(res.headers.get("content-type")).toContain("text/event-stream");
  const reader = res.body!.getReader();
  let text = "";
  while (!text.includes("event: resync")) text += new TextDecoder().decode((await reader.read()).value);
  plane.bus.publish({ topic: "job", id: "j-b", repositoryId: repoB, at: new Date().toISOString() });
  plane.bus.publish({ topic: "job", id: "j-a", repositoryId: repoA, at: new Date().toISOString() });
  let more = "";
  while (!more.includes("j-a")) more += new TextDecoder().decode((await reader.read()).value);
  expect(more).not.toContain("j-b");
  await reader.cancel();
});

test("the coordinator never fails a run it observes before its jobs are visible (creation race)", async () => {
  const [run] = await db.insert(schema.validationRun).values({ name: "race", mode: "production", requestedBy: "user:test" }).returning();
  await coordinateRuns();
  const [after] = await db.select().from(schema.validationRun).where(eq(schema.validationRun.id, run!.id));
  expect(after!.status).toBe("queued");
});
