/**
 * Analyst workflow through the HTTP API (app.handle — no socket): authentication and repository
 * scoping, queue → workspace, recording a decision that survives a reload, the accepted-risk /
 * false-positive distinction, optimistic concurrency, scanner re-import precedence, agent-write
 * refusal, and the hand-off. PGlite by default, real Postgres with TEST_DATABASE_URL.
 */
import { describe, expect, test } from "bun:test";
import { db } from "../src/db/index.ts";
import { writeVerdict } from "../src/db/queries.ts";
import { persistParsedScan } from "../src/pipeline/upsert.ts";
import type { CanonicalObservation, ParsedScan } from "../src/adapters/types.ts";
import { authenticate, hashToken, loadAuthConfig, type AuthConfig } from "../src/auth.ts";
import { makeApp } from "../src/index.ts";
import { rejectionOf } from "./pg.ts";

const run = `aw${Date.now().toString(36)}`;
const REPO_A = `team-a/${run}-orders`, REPO_B = `team-b/${run}-billing`;
const TOK = { alice: "tok-alice-analyst", vic: "tok-vic-viewer", bob: "tok-bob-other", ci: "tok-ci-ingest", nora: "tok-nora-none" };
const auth: AuthConfig = { mode: "tokens", entries: [
  { id: "alice", tokenSha256: hashToken(TOK.alice), roles: ["analyst"], repos: ["team-a/*"] },
  { id: "vic", tokenSha256: hashToken(TOK.vic), roles: ["viewer"], repos: [REPO_A] },
  { id: "bob", tokenSha256: hashToken(TOK.bob), roles: ["analyst"], repos: ["team-b/*"] },
  { id: "ci", tokenSha256: hashToken(TOK.ci), roles: ["ingest"], repos: [REPO_A] },
  { id: "nora", tokenSha256: hashToken(TOK.nora), roles: ["viewer"], repos: [`nobody/${run}-*`] },
] };
const app = makeApp({ auth });

async function call(method: string, path: string, token?: string, body?: unknown) {
  const headers: Record<string, string> = {};
  if (token) headers.authorization = `Bearer ${token}`;
  if (body !== undefined) headers["content-type"] = "application/json";
  const res = await app.handle(new Request(`http://local${path}`, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) }));
  const text = await res.text();
  let json: any; try { json = JSON.parse(text); } catch { json = undefined; }
  return { status: res.status, json, text };
}

const ob = (id: string, o: Partial<CanonicalObservation> = {}): CanonicalObservation => ({
  findingClass: "sast", title: `SQL Injection ${id}`, category: "SQL Injection", cwe: "CWE-89", normalizedSeverity: "high",
  toolFindingId: id, toolRuleId: "rule.sqli", severityRaw: "ERROR", message: "Tainted SQL. <img src=x onerror=alert(1)> @here ```",
  findingLocation: { file: "src/db.ts", line: 20 }, location: { file: "src/db.ts", line: 20, snippet: "db.query(sql)" },
  fingerprintHints: { toolInstanceId: id }, raw: { ruleId: "rule.sqli", properties: { precision: "high" } },
  codeFlows: [[{ role: "source", file: "src/api.ts", line: 5, snippet: "req.query.q" }, { role: "sink", file: "src/db.ts", line: 20, snippet: "db.query(sql)" }]],
  ...o,
});
const scanOf = (repo: string, observations: CanonicalObservation[], commitSha?: string): ParsedScan => ({
  repository: { source: "gitlab", pathWithNamespace: repo },
  scan: { toolKey: "semgrep", scanType: "sast", ingestionSource: "file", sourceRef: "ci.sarif", commitSha, branch: "main" },
  observations,
});
const idOf = async (title: string) => (await db.query.finding.findFirst({ columns: { id: true }, where: (f, { eq }) => eq(f.title, title) }))!.id;

const SHA = "abcdef1234567890abcdef1234567890abcdef12";
await persistParsedScan(scanOf(REPO_A, [ob(`${run}-1`), ob(`${run}-2`), ob(`${run}-3`, { humanVerdict: { outcome: "refuted_fp", reasoning: "Suppressed in SSC" } })], SHA));
await persistParsedScan(scanOf(REPO_A, [ob(`${run}-nocommit`, { title: `Path traversal ${run}`, cwe: "CWE-22" })]));
await persistParsedScan(scanOf(REPO_B, [ob(`${run}-b1`, { title: `Billing SQLi ${run}` })], SHA));
// a B-only tool + severity: must never surface in A's aggregates
await persistParsedScan({ ...scanOf(REPO_B, [ob(`${run}-b2`, { title: `Billing secret ${run}`, normalizedSeverity: "critical" })], SHA), scan: { toolKey: `bonly-${run}`, scanType: "sast", ingestionSource: "file", sourceRef: "b.sarif" } });
const F1 = await idOf(`SQL Injection ${run}-1`), F2 = await idOf(`SQL Injection ${run}-2`), F3 = await idOf(`SQL Injection ${run}-3`);
const FN = await idOf(`Path traversal ${run}`), FB = await idOf(`Billing SQLi ${run}`);

describe("authentication and repository authorization", () => {
  test("auth must be configured explicitly; unknown tokens are rejected", () => {
    expect(() => loadAuthConfig({})).toThrow(/not configured/);
    expect(loadAuthConfig({ AUTH_MODE: "dev" })).toEqual({ mode: "dev" });
    expect(authenticate(auth, "Bearer nope")).toBeNull();
    expect(authenticate(auth, undefined)).toBeNull();
    expect(authenticate(auth, `Bearer ${TOK.alice}`)?.id).toBe("alice");
  });

  test("every data route needs a token (401); public routes stay public", async () => {
    for (const p of ["/api/me", "/api/findings", `/api/findings/${F1}`, `/api/findings/${F1}/source`, `/api/findings/${F1}/handoff`, "/findings", `/findings/${F1}`, "/summary", "/queue"]) {
      expect((await call("GET", p)).status).toBe(401);
    }
    expect((await call("POST", `/api/findings/${F1}/decision`, undefined, { outcome: "inconclusive", rationale: "x" })).status).toBe(401);
    expect((await call("POST", `/ingest/sarif?repo=${REPO_A}`)).status).toBe(401);
    expect((await call("GET", "/health")).status).toBe(200);
    expect((await call("GET", "/")).status).toBe(200);
  });

  test("a finding outside the caller's repositories is forbidden — detail, evidence, hand-off, decision", async () => {
    for (const p of [`/api/findings/${FB}`, `/api/findings/${FB}/source`, `/api/findings/${FB}/handoff`, `/findings/${FB}`]) {
      expect((await call("GET", p, TOK.alice)).status).toBe(403);
    }
    const d = await call("POST", `/api/findings/${FB}/decision`, TOK.alice, { outcome: "inconclusive", rationale: "x" });
    expect(d.status).toBe(403);
    expect((await call("GET", `/api/findings/${FB}`, TOK.bob)).status).toBe(200);
  });

  test("queue and repository list are scoped server-side", async () => {
    const mine = (await call("GET", "/api/findings?review=", TOK.alice)).json as any[];
    expect(mine.some((f) => f.id === F1)).toBe(true);
    expect(mine.some((f) => f.id === FB)).toBe(false);
    const repos = (await call("GET", "/api/repositories", TOK.alice)).json as any[];
    expect(repos.map((r) => r.path)).toContain(REPO_A);
    expect(repos.map((r) => r.path)).not.toContain(REPO_B);
    // the Phase-0 summary is scoped too (no longer "*"-only): only A's findings are counted
    const legacy = (await call("GET", "/summary", TOK.alice)).json as Record<string, number>;
    expect(Object.values(legacy).reduce((a, b) => a + b, 0)).toBe(mine.length);
  });

  test("ingest needs the ingest role for that repository", async () => {
    expect((await call("POST", `/ingest/sarif?repo=${REPO_A}`, TOK.alice)).status).toBe(403);
    expect((await call("POST", `/ingest/sarif?repo=${REPO_B}`, TOK.ci)).status).toBe(403);
  });

  test("a viewer can read but not decide", async () => {
    expect((await call("GET", `/api/findings/${F1}`, TOK.vic)).status).toBe(200);
    const d = await call("POST", `/api/findings/${F1}/decision`, TOK.vic, { outcome: "inconclusive", rationale: "x" });
    expect(d.status).toBe(403);
  });
});

describe("queue → workspace", () => {
  test("filters: open findings, by repository, tool and text", async () => {
    const repoId = ((await call("GET", "/api/repositories", TOK.alice)).json as any[]).find((r) => r.path === REPO_A).id;
    const open = (await call("GET", `/api/findings?review=open&repo=${repoId}`, TOK.alice)).json as any[];
    expect(open.map((f) => f.id).sort()).toEqual([F1, F2, F3, FN].sort()); // F3: legacy suppression row is scanner state, still open
    expect(open.every((f) => f.repository === REPO_A && f.reviewStatus === "unreviewed")).toBe(true);
    const q = (await call("GET", `/api/findings?review=&repo=${repoId}&q=${encodeURIComponent("Path traversal")}`, TOK.alice)).json as any[];
    expect(q.map((f) => f.id)).toEqual([FN]);
    expect(((await call("GET", `/api/findings?repo=${repoId}&tool=codeql&review=`, TOK.alice)).json as any[])).toHaveLength(0);
    expect((await call("GET", "/api/findings?review=bogus", TOK.alice)).status).toBe(400);
  });

  test("the workspace shows the scanner record, metadata, trace and scanned commit", async () => {
    const w = (await call("GET", `/api/findings/${F1}`, TOK.alice)).json;
    expect(w.repository.path).toBe(REPO_A);
    expect(w.revision.scannedCommit).toBe(SHA);
    expect(w.revision.note).toBeNull();
    expect(w.scannerFindings[0]).toMatchObject({ tool: "semgrep", toolRuleId: "rule.sqli", severityRaw: "ERROR", commitSha: SHA });
    expect(JSON.parse(w.scannerFindings[0].raw)).toEqual({ ruleId: "rule.sqli", properties: { precision: "high" } });
    expect(w.traces[0].nodes.map((n: any) => n.role)).toEqual(["source", "sink"]);
    expect(w.reviewStatus).toBe("unreviewed");
    expect(w.decision).toBeNull();
  });

  test("an unknown scanned commit is stated explicitly; source evidence without a provider is 501", async () => {
    const w = (await call("GET", `/api/findings/${FN}`, TOK.alice)).json;
    expect(w.revision.scannedCommit).toBeNull();
    expect(w.revision.note).toContain("may not be the scanned version");
    expect((await call("GET", `/api/findings/${FN}/source`, TOK.alice)).status).toBe(501);
  });

  test("a legacy imported suppression row is scanner state — not a decision, not accepted risk", async () => {
    const w = (await call("GET", `/api/findings/${F3}`, TOK.alice)).json;
    expect(w.decision).toBeNull();
    expect(w.reviewStatus).toBe("unreviewed");
    expect(w.sourceTriage).toEqual([expect.objectContaining({ kind: "suppressed", legacy: true, label: "Suppressed at source — reason unknown" })]);
    expect(w.currentDecisionId).not.toBeNull(); // the legacy row is what an analyst decision supersedes
  });
});

describe("analyst decision", () => {
  test("invalid decisions are refused with a reason", async () => {
    const bad = [
      { outcome: "refuted_fp", resolution: "accepted_risk", rationale: "ok", evidence: [{ file: "src/db.ts", line: 20 }] },
      { outcome: "inconclusive", resolution: "wont_fix", rationale: "ok" },
      { outcome: "supported_tp", rationale: "   ", evidence: [{ file: "src/db.ts", line: 20 }] },
      { outcome: "supported_tp", rationale: "no evidence" },
    ];
    for (const b of bad) expect((await call("POST", `/api/findings/${F1}/decision`, TOK.alice, b)).status).toBe(400);
    expect((await call("POST", `/api/findings/${F1}/decision`, TOK.alice, { outcome: "exploitable", rationale: "x" })).status).toBe(422);
  });

  test("a decision persists across reloads with attribution, and shows in the queue", async () => {
    const r = await call("POST", `/api/findings/${F1}/decision`, TOK.alice, {
      outcome: "supported_tp", resolution: "remediate", rationale: "q param concatenated into SQL at db.ts:20",
      evidence: [{ file: "src/db.ts", line: 20, note: "concatenation" }], commitSha: SHA, expectedCurrentId: null,
    });
    expect(r.status).toBe(200);
    for (let i = 0; i < 2; i++) { // "reload" = a fresh read
      const w = (await call("GET", `/api/findings/${F1}`, TOK.alice)).json;
      expect(w.decision).toMatchObject({ outcome: "supported_tp", resolution: "remediate", origin: "analyst", actor: "user:alice", commitSha: SHA, current: true });
      expect(w.decision.evidence).toEqual([{ file: "src/db.ts", line: 20, note: "concatenation" }]);
      expect(w.reviewStatus).toBe("decided");
      expect(w.finding.lifecycleStatus).toBe("triaged");
    }
    const row = ((await call("GET", "/api/findings?review=decided", TOK.alice)).json as any[]).find((f) => f.id === F1);
    expect(row.decision).toMatchObject({ outcome: "supported_tp", resolution: "remediate", origin: "analyst" });
  });

  test("accepted risk keeps the finding VALID (never stored as a false positive)", async () => {
    const r = await call("POST", `/api/findings/${F2}/decision`, TOK.alice, {
      outcome: "supported_tp", resolution: "accepted_risk", rationale: "internal admin tool, risk accepted by owner",
      evidence: [{ file: "src/db.ts", line: 20 }], expectedCurrentId: null,
    });
    expect(r.status).toBe(200);
    const v = await db.query.verdict.findFirst({ where: (v, { and, eq }) => and(eq(v.findingId, F2), eq(v.superseded, false), eq(v.decidedBy, "human")) });
    expect(v).toMatchObject({ outcome: "supported_tp", resolution: "accepted_risk" });
  });

  test("a stale form (the decision changed meanwhile) is a 409, not a silent overwrite", async () => {
    const d = await call("POST", `/api/findings/${F1}/decision`, TOK.alice, { outcome: "inconclusive", rationale: "re-check", expectedCurrentId: null });
    expect(d.status).toBe(409);
  });

  test("a revised decision supersedes the old one; history keeps both", async () => {
    const cur = (await call("GET", `/api/findings/${F1}`, TOK.alice)).json.currentDecisionId;
    const d = await call("POST", `/api/findings/${F1}/decision`, TOK.alice, { outcome: "hardening", resolution: "deferred", rationale: "WAF + parameterized upstream", evidence: [{ file: "src/db.ts", line: 20 }], expectedCurrentId: cur });
    expect(d.status).toBe(200);
    const w = (await call("GET", `/api/findings/${F1}`, TOK.alice)).json;
    expect(w.history.map((h: any) => [h.outcome, h.current])).toEqual([["hardening", true], ["supported_tp", false]]);
  });

  test("agent writes are refused over an analyst decision", async () => {
    const err = await rejectionOf(writeVerdict({ findingId: F1, outcome: "refuted_fp", decidedBy: "adjudicator", evidence: [{ file: "src/db.ts", line: 20 }] }));
    expect(err?.message).toContain("human verdict");
  });

  test("a scanner re-import with a different label does not supersede the analyst decision (kept as not-applied, once)", async () => {
    const reimport = () => persistParsedScan(scanOf(REPO_A, [ob(`${run}-2`, { humanVerdict: { outcome: "refuted_fp", reasoning: "SSC Analysis = Not an Issue" } })], SHA));
    await reimport(); await reimport();
    const w = (await call("GET", `/api/findings/${F2}`, TOK.alice)).json;
    expect(w.decision).toMatchObject({ outcome: "supported_tp", resolution: "accepted_risk", origin: "analyst" });
    const notApplied = w.history.filter((h: any) => h.notApplied);
    expect(notApplied).toHaveLength(1);
    expect(notApplied[0]).toMatchObject({ outcome: "refuted_fp", origin: "import", current: false });
  });
});

describe("summary cards (server-side scope)", () => {
  const sum = async (tok: string, qs = "") => (await call("GET", `/api/summary${qs}`, tok)).json;
  const list = async (tok: string, qs: string) => (await call("GET", `/api/findings?${qs}`, tok)).json as any[];

  test("counts equal the queue for every card, with the card's own dimension released", async () => {
    const repoId = ((await call("GET", "/api/repositories", TOK.alice)).json as any[]).find((r) => r.path === REPO_A).id;
    const base = `repo=${repoId}`;
    const s = await sum(TOK.alice, `?${base}&review=open&severity=high`);
    expect(s.total).toBe((await list(TOK.alice, `${base}&review=open&severity=high`)).length);
    for (const r of ["open", "unreviewed", "ai_assessed", "decided"]) // review cards keep the severity filter
      expect(s.byReview[r]).toBe((await list(TOK.alice, `${base}&review=${r}&severity=high`)).length);
    for (const v of ["critical", "high", "medium", "low", "info"]) // severity cards keep the review filter
      expect(s.bySeverity[v]).toBe((await list(TOK.alice, `${base}&review=open&severity=${v}`)).length);
    expect(s.byReview.open).toBe(s.byReview.unreviewed + s.byReview.ai_assessed);
  });

  test("another repository never leaks through totals, severities or tools", async () => {
    const a = await sum(TOK.alice);
    const mine = await list(TOK.alice, "review=");
    expect(a.byReview.open + a.byReview.decided).toBe(mine.length);
    expect(a.byTool.map((t: any) => t.tool)).not.toContain(`bonly-${run}`);
    expect(a.bySeverity.critical).toBe(mine.filter((f) => f.severity === "critical").length);
    const bId = ((await call("GET", "/api/repositories", TOK.bob)).json as any[]).find((r) => r.path === REPO_B).id;
    expect((await sum(TOK.alice, `?repo=${bId}`)).total).toBe(0); // naming B's id does not widen the scope
    const b = await sum(TOK.bob);
    expect(b.byTool.map((t: any) => t.tool)).toContain(`bonly-${run}`);
    expect(b.bySeverity.critical).toBeGreaterThanOrEqual(1);
  });

  test("no accessible repository → zeros (and an empty Phase-0 summary)", async () => {
    const z = await sum(TOK.nora);
    expect(z).toMatchObject({ total: 0, byReview: { open: 0, decided: 0 }, byTool: [], sourceSuppressed: 0 });
    expect((await call("GET", "/summary", TOK.nora)).json).toEqual({});
    expect((await call("GET", "/api/summary")).status).toBe(401);
  });
});

describe("hand-off", () => {
  test("markdown carries repo, commit, evidence, decision and next steps; untrusted text is fenced", async () => {
    const r = await call("GET", `/api/findings/${F1}/handoff`, TOK.alice);
    expect(r.status).toBe(200);
    const md = r.text;
    expect(md).toContain(REPO_A);
    expect(md).toContain(SHA);
    expect(md).toContain("Valid weakness — not exploitable as deployed");
    expect(md).toContain("Deferred");
    expect(md).toContain("`src/db.ts:20`");
    expect(md).toContain("## Proposed next steps");
    // the scanner message contains ``` — the fence must be longer, so the message can't break out
    expect(md).toMatch(/````text\nTainted SQL\. <img src=x onerror=alert\(1\)> @here ```\n````/);
    const j = (await call("GET", `/api/findings/${FN}/handoff?format=json`, TOK.alice)).json;
    expect(j.markdown).toContain("unknown — not recorded by the scan");
    expect(j.markdown).toContain("Pin future scans to a commit");
  });
});
