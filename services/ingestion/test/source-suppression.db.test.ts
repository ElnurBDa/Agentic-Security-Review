/**
 * design rule regression: source suppression / policy waivers are SCANNER STATE. They never create a human
 * verdict, never read as a false positive, and read as accepted risk only when the source explicitly
 * records it. Legacy rows imported before design rule are kept (no rewrite) and read as scanner state;
 * analyst decisions are never overridden by a scanner state or a conflicting imported label.
 */
import { describe, expect, test } from "bun:test";
import { db } from "../src/db/index.ts";
import { findingDetail, listFindings, recordAnalystDecision } from "../src/db/queries.ts";
import { persistParsedScan, recordHumanVerdict } from "../src/pipeline/upsert.ts";
import { humanVerdictFor, sscSourceState, type SscIssue } from "../src/adapters/fortify-ssc.ts";
import { parseAuditXml } from "../src/adapters/fortify-fpr.ts";
import { iqSourceState } from "../src/adapters/sonatype-iq.ts";
import type { CanonicalObservation, ParsedScan } from "../src/adapters/types.ts";
import { buildWorkspace, handoffMarkdown, sourceStateLabel } from "../src/workspace.ts";

const ANALYSIS_TAG = "00000000-0000-4000-8000-000000000001";
const run = `ss${Date.now().toString(36)}`;
const scanOf = (o: Partial<CanonicalObservation>, id: string): ParsedScan => ({
  repository: { source: "gitlab", pathWithNamespace: `team/${run}` },
  scan: { toolKey: "fortify-ssc", scanType: "sast", ingestionSource: "api", sourceRef: "ssc:pv/1:SCA" },
  observations: [{ findingClass: "sast", title: `Finding ${id}`, normalizedSeverity: "high", toolFindingId: id,
    findingLocation: { file: "a.java", line: 3 }, location: { file: "a.java", line: 3 }, fingerprintHints: { toolInstanceId: id }, raw: { id }, ...o }],
});
const idOf = async (id: string) => (await db.query.finding.findFirst({ columns: { id: true }, where: (f, { eq }) => eq(f.title, `Finding ${id}`) }))!.id;
const workspace = async (fid: string) => buildWorkspace((await findingDetail(fid))!, { stale: false });
const humanRows = (fid: string) => db.query.verdict.findMany({ where: (v, { and, eq }) => and(eq(v.findingId, fid), eq(v.decidedBy, "human")) });

describe("adapters: suppression is source state, never a verdict", () => {
  test("Fortify SSC: a suppressed issue yields no human verdict; the Analysis tag still does", () => {
    const issue = { id: 1, suppressed: true } as SscIssue;
    expect(humanVerdictFor(issue)).toBeUndefined();
    expect(sscSourceState(issue)).toEqual({ suppressed: true });
    const tagged = { customTagValues: [{ customTagGuid: ANALYSIS_TAG, tagValue: "Not an Issue" }] };
    // an explicit analysis tag is a real human label — suppression on the same issue does not change that
    expect(humanVerdictFor(issue, tagged)).toEqual({ outcome: "refuted_fp", reasoning: "SSC Analysis = Not an Issue" });
    expect(sscSourceState(issue, tagged)).toEqual({ suppressed: true, analysis: "Not an Issue" });
    expect(sscSourceState({ id: 2, suppressed: false } as SscIssue)).toBeUndefined();
  });

  test("Fortify FPR audit.xml: suppressed → state only; Analysis tag → verdict", () => {
    const xml = `<Audit><IssueList>
      <Issue instanceId="I1" suppressed="true"/>
      <Issue instanceId="I2" suppressed="false"><Tag id="${ANALYSIS_TAG}"><Value>Exploitable</Value></Tag></Issue>
      <Issue instanceId="I3" suppressed="true"><Tag id="${ANALYSIS_TAG}"><Value>Not an Issue</Value></Tag></Issue>
    </IssueList></Audit>`;
    const m = parseAuditXml(xml);
    expect(m.get("I1")).toEqual({ verdict: undefined, state: { suppressed: true } });
    expect(m.get("I2")?.verdict).toEqual({ outcome: "supported_tp", reasoning: "FPR Analysis = Exploitable" });
    expect(m.get("I3")).toEqual({ verdict: { outcome: "refuted_fp", reasoning: "FPR Analysis = Not an Issue" }, state: { suppressed: true, analysis: "Not an Issue" } });
  });

  test("Sonatype IQ: a policy waiver is state, not a verdict or accepted risk", () => {
    expect(iqSourceState(undefined, true)).toEqual({ waived: true });
    expect(iqSourceState("Open", false)).toEqual({ status: "Open" });
    expect(iqSourceState(undefined, false)).toBeUndefined();
  });

  test("labels: unknown reason is stated; accepted risk only when the source says so", () => {
    expect(sourceStateLabel({ suppressed: true })?.label).toBe("Suppressed at source — reason unknown");
    expect(sourceStateLabel({ suppressed: true, suppressionReason: "test code" })?.label).toBe("Suppressed at source — reason: test code");
    expect(sourceStateLabel({ waived: true })).toMatchObject({ kind: "waived", label: expect.stringContaining("not verified as an accepted-risk decision") });
    expect(sourceStateLabel({ suppressed: true, riskAccepted: true })?.kind).toBe("risk_accepted");
  });
});

describe("persistence and reading", () => {
  test("a suppressed sighting creates NO human verdict; the finding stays open, marked suppressed", async () => {
    await persistParsedScan(scanOf({ sourceState: { suppressed: true } }, `${run}-new`));
    const fid = await idOf(`${run}-new`);
    expect(await humanRows(fid)).toHaveLength(0);
    const row = (await listFindings({ review: "open", limit: 5000 })).find((f) => f.id === fid)!;
    expect(row).toMatchObject({ reviewStatus: "unreviewed", decision: null, sourceState: { suppressed: true, waived: false, riskAccepted: false, legacy: false } });
    const w = await workspace(fid);
    expect(w.decision).toBeNull();
    expect(w.sourceTriage[0]).toMatchObject({ tool: "fortify-ssc", kind: "suppressed", label: "Suppressed at source — reason unknown" });
    const md = handoffMarkdown(w, { generatedAt: new Date(0), generatedBy: "t" });
    expect(md).toContain("Source triage state (scanner state, not a decision)");
    expect(md).not.toMatch(/accepted risk|false positive/i);
  });

  test("legacy suppression rows are kept as they are and read as scanner state", async () => {
    await persistParsedScan(scanOf({}, `${run}-legacy`));
    const fid = await idOf(`${run}-legacy`);
    await recordHumanVerdict(fid, { outcome: "refuted_fp", reasoning: "Suppressed in SSC" }, "import:fortify-ssc");
    const [row] = await humanRows(fid);
    expect(row).toMatchObject({ outcome: "refuted_fp", reasoning: "Suppressed in SSC", superseded: false }); // not rewritten
    const w = await workspace(fid);
    expect(w.decision).toBeNull();
    expect(w.reviewStatus).toBe("unreviewed");
    expect(w.sourceTriage).toEqual([expect.objectContaining({ legacy: true, kind: "suppressed" })]);
    expect((await listFindings({ review: "decided", limit: 5000 })).some((f) => f.id === fid)).toBe(false);
    // an analyst decision supersedes the legacy row; history keeps it, labelled
    await recordAnalystDecision({ findingId: fid, actorId: "alice", outcome: "supported_tp", resolution: "accepted_risk",
      rationale: "owner accepted the risk in ticket SEC-1", evidence: [{ file: "a.java", line: 3 }], expectedCurrentId: w.currentDecisionId });
    const w2 = await workspace(fid);
    expect(w2.decision).toMatchObject({ origin: "analyst", outcome: "supported_tp", resolution: "accepted_risk" });
    expect(w2.history.find((h) => h.legacySourceState === "suppressed")).toMatchObject({ current: false });
  });

  test("an explicit imported analysis label is still a decision (unchanged)", async () => {
    await persistParsedScan(scanOf({ humanVerdict: { outcome: "refuted_fp", reasoning: "SSC Analysis = Not an Issue" }, sourceState: { analysis: "Not an Issue" } }, `${run}-nai`));
    const w = await workspace(await idOf(`${run}-nai`));
    expect(w.decision).toMatchObject({ origin: "import", outcome: "refuted_fp", legacySourceState: null });
    expect(w.sourceTriage).toHaveLength(0); // an analysis tag alone is not a suppression
  });

  test("a later suppressed sighting never overrides an analyst decision; the scanner state is still shown", async () => {
    await persistParsedScan(scanOf({}, `${run}-keep`));
    const fid = await idOf(`${run}-keep`);
    await recordAnalystDecision({ findingId: fid, actorId: "alice", outcome: "supported_tp", resolution: "remediate", rationale: "real", evidence: [{ file: "a.java", line: 3 }] });
    const again = scanOf({ sourceState: { suppressed: true } }, `${run}-keep`);
    again.scan.sourceRef = "ssc:pv/1:SCA#2";
    await persistParsedScan(again);
    const w = await workspace(fid);
    expect(w.decision).toMatchObject({ origin: "analyst", outcome: "supported_tp", resolution: "remediate" });
    expect(w.sourceTriage[0]).toMatchObject({ kind: "suppressed" });
  });
});
