/**
 * Analyst workflow with source evidence, on the labelled demo fixture (no GitLab, no model):
 * the code shown carries the revision it was read at — the scanned commit, or the branch tip with
 * the snippet mismatch / missing file stated — and an AI assessment run after an analyst decision
 * never overwrites it. Experiment results stay out of the workspace.
 */
import { describe, expect, test } from "bun:test";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { db } from "@agentic-security-review/ingestion/db";
import { makeApp } from "../../ingestion/src/index.ts";
import { persistParsedScan } from "../../ingestion/src/pipeline/upsert.ts";
import { adjudicateFinding } from "../src/core/runner.ts";
import { makeSourceEvidenceProvider } from "../src/product/source-evidence.ts";
import { FIXTURE_HEAD_COMMIT, FIXTURE_SCANNED_COMMIT, fixtureSourceClient, seedFixture } from "../src/product/fixture.ts";

const app = makeApp({ auth: { mode: "dev" }, sourceEvidence: makeSourceEvidenceProvider({ source: () => undefined }) });
const get = async (p: string) => { const r = await app.handle(new Request(`http://local${p}`)); return { status: r.status, json: await r.json() as any }; };
const post = async (p: string, body: unknown) => {
  const r = await app.handle(new Request(`http://local${p}`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) }));
  return { status: r.status, json: await r.json() as any };
};
const ids = await seedFixture();
const transcriptDir = await mkdtemp(join(tmpdir(), "aw-transcripts-"));
const fixture = { source: fixtureSourceClient() };

describe("source evidence provenance (fixture)", () => {
  test("pinned scan → code at the scanned commit, matching the scanner's snippet", async () => {
    const { status, json: ev } = await get(`/api/findings/${ids.sqli}/source`);
    expect(status).toBe(200);
    expect(ev).toMatchObject({ available: true, fixture: true, scannedCommit: FIXTURE_SCANNED_COMMIT, sameAsScanned: true });
    expect(ev.revision).toMatchObject({ status: "pinned", resolvedSha: FIXTURE_SCANNED_COMMIT });
    const repoWins = ev.windows.filter((w: any) => w.file.endsWith("OrderRepository.java"));
    expect(repoWins).toHaveLength(1); // overlapping windows of one file are merged
    const sink = repoWins[0];
    expect(sink.snippetMatch).toBe("exact");
    expect(sink.text.split("\n").map((l: string) => Number(l.split(":")[0]))).toEqual(Array.from({ length: sink.toLine - sink.fromLine + 1 }, (_, i) => sink.fromLine + i));
    expect(sink.text).toContain("17:             ResultSet rs = st.executeQuery(sql);");
  });

  test("unpinned scan → branch tip, labelled as not the scanned version, with the changed code flagged", async () => {
    const { json: ev } = await get(`/api/findings/${ids.pathTraversal}/source`);
    expect(ev.scannedCommit).toBeNull();
    expect(ev.sameAsScanned).toBeNull();
    expect(ev.revision).toMatchObject({ status: "unpinned", resolvedSha: FIXTURE_HEAD_COMMIT });
    expect(ev.revision.basis).toContain("not the scanned revision");
    expect(ev.windows[0].snippetMatch).toBe("mismatch");
    expect(new Set(ev.windows.map((w: any) => `${w.file}:${w.fromLine}-${w.toLine}`)).size).toBe(ev.windows.length);
    const w = (await get(`/api/findings/${ids.pathTraversal}`)).json;
    expect(w.revision.note).toContain("may not be the scanned version");
  });

  test("a file absent at the resolved revision is reported missing, never substituted", async () => {
    const { json: ev } = await get(`/api/findings/${ids.hardcodedKey}/source`);
    expect(ev.available).toBe(false);
    expect(ev.missing).toEqual([expect.objectContaining({ file: expect.stringContaining("ApiKeys.java"), reason: "not-found-at-ref" })]);
    expect(ev.windows).toHaveLength(0);
  });

  test("a non-fixture repository without GitLab access says so instead of showing other code", async () => {
    const tag = `aw-live-${Date.now().toString(36)}`;
    await persistParsedScan({
      repository: { source: "gitlab", pathWithNamespace: `team/${tag}` },
      scan: { toolKey: "semgrep", scanType: "sast", ingestionSource: "file", sourceRef: "ci.sarif", commitSha: FIXTURE_SCANNED_COMMIT },
      observations: [{ findingClass: "sast", title: tag, normalizedSeverity: "low", toolFindingId: tag, findingLocation: { file: "a.ts", line: 3 }, location: { file: "a.ts", line: 3 }, fingerprintHints: { toolInstanceId: tag }, raw: {} }],
    });
    const f = await db.query.finding.findFirst({ columns: { id: true }, where: (x, { eq }) => eq(x.title, tag) });
    const { json: ev } = await get(`/api/findings/${f!.id}/source`);
    expect(ev).toMatchObject({ available: false, fixture: false, windows: [], scannedCommit: FIXTURE_SCANNED_COMMIT });
    expect(ev.revision.status).toBe("snippet-only");
    expect(ev.reason).toContain("source not fetched");
  });
});

describe("AI assessment vs analyst decision", () => {
  test("a later AI assessment cannot overwrite the analyst decision", async () => {
    const before = (await get(`/api/findings/${ids.sqli}`)).json;
    const saved = await post(`/api/findings/${ids.sqli}/decision`, {
      outcome: "supported_tp", resolution: "remediate", rationale: "customer param concatenated into SQL (OrderRepository.java:16-17)",
      evidence: [{ file: "src/main/java/demo/orders/OrderRepository.java", line: 16 }], commitSha: FIXTURE_SCANNED_COMMIT,
      expectedCurrentId: before.currentDecisionId,
    });
    expect(saved.status).toBe(200);
    const sv = await adjudicateFinding(ids.sqli, "now-blind-neutral", { write: true, transcriptDir }, fixture);
    expect(sv?.writeSkipped).toContain("human verdict");
    const after = (await get(`/api/findings/${ids.sqli}`)).json;
    expect(after.decision).toMatchObject({ id: saved.json.id, outcome: "supported_tp", resolution: "remediate", origin: "analyst", actor: "user:dev-local" });
    const agentRows = await db.query.verdict.findMany({ where: (v, { and, eq, ne }) => and(eq(v.findingId, ids.sqli), ne(v.decidedBy, "human")) });
    expect(agentRows.every((v) => +v.createdAt < +new Date(saved.json.createdAt))).toBe(true);
  });

  test("an AI assessment on an undecided finding is shown as advisory with its limitations", async () => {
    const mock = { provider: "mock" as const, model: "mock" };
    const roleModels = { av: mock, "av-anti": mock, ah: mock, judge: mock, triage: mock, classifier: mock };
    await adjudicateFinding(ids.pathTraversal, "now-blind-neutral", { write: true, config: { roleModels }, transcriptDir }, fixture);
    const w = (await get(`/api/findings/${ids.pathTraversal}`)).json;
    expect(w.reviewStatus).toBe("ai_assessed");
    expect(w.decision).toBeNull();
    const a = w.aiAssessments[0];
    expect(a.mock).toBe(true);
    expect(a.evidenceRevision.status).toBe("unpinned");
    expect(a.limitations.join(" ")).toContain("branch tip, not the scanned revision");
    expect(a.limitations.join(" ")).toContain("differs from the scanner's snippet");
    const md = (await get(`/api/findings/${ids.pathTraversal}/handoff?format=json`)).json.markdown as string;
    expect(md).toContain("FIXTURE DATA");
    expect(md).toContain("MOCK — not a real analysis");
  });

  test("experiment results stay out of production decisions and out of the workspace", async () => {
    const batch = `aw-exp-${Date.now().toString(36)}`;
    await adjudicateFinding(ids.weakHash, "b0-single", { experimentId: batch, transcriptDir }, fixture);
    const cells = await db.query.strategyResult.findMany({ where: (r, { eq }) => eq(r.batchLabel, batch) });
    expect(cells).toHaveLength(1);
    const w = (await get(`/api/findings/${ids.weakHash}`)).json;
    expect(w.aiAssessments).toHaveLength(0);
    expect(w.decision).toBeNull(); // source suppression is not a decision
    expect(w.sourceTriage).toEqual([expect.objectContaining({ tool: "semgrep", kind: "suppressed", label: "Suppressed at source — reason unknown", legacy: false })]);
  });

  test("re-seeding the fixture (scanner re-import) keeps the analyst decision", async () => {
    await post(`/api/findings/${ids.weakHash}/decision`, {
      outcome: "supported_tp", resolution: "remediate", rationale: "MD5 for passwords is not acceptable",
      evidence: [{ file: "src/main/java/demo/orders/PasswordUtil.java", line: 7 }],
    });
    await seedFixture();
    const w = (await get(`/api/findings/${ids.weakHash}`)).json;
    expect(w.decision).toMatchObject({ outcome: "supported_tp", origin: "analyst" });
  });
});
