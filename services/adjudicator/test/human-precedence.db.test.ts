/**
 * Human-precedence guard, end to end through `adjudicateFinding` (the `run --write` path) — not just
 * the pure `productionWrite` decision. Runs on PGlite by default and on a real Postgres server in CI
 * (TEST_DATABASE_URL, see ingestion test/pg.ts), where it exercises the postgres-js driver, the
 * partial unique index on current human verdicts and the guard inside `writeVerdict` together.
 */
import { describe, expect, test } from "bun:test";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { db } from "@agentic-security-review/ingestion/db";
import { listFindings, writeVerdict } from "@agentic-security-review/ingestion/queries";
import { persistParsedScan, recordHumanVerdict } from "../../ingestion/src/pipeline/upsert.ts";
import type { CanonicalObservation, ParsedScan } from "../../ingestion/src/adapters/types.ts";
import { rejectionOf, usingRealPostgres } from "../../ingestion/test/pg.ts";
import { adjudicateFinding } from "../src/core/runner.ts";

const run = `hp${Date.now().toString(36)}`;
let n = 0;

async function seed(humanVerdict?: CanonicalObservation["humanVerdict"]): Promise<string> {
  const id = `${run}-${++n}`;
  const scan: ParsedScan = {
    repository: { source: "gitlab", pathWithNamespace: `test/${id}` },
    scan: { toolKey: "semgrep", scanType: "sast", ingestionSource: "file", sourceRef: "ci.sarif" },
    observations: [{
      findingClass: "sast", title: `Finding ${id}`, category: "SQL Injection", cwe: "CWE-89",
      normalizedSeverity: "high", toolFindingId: id, findingLocation: { file: "src/db.ts", line: 20 },
      location: { file: "src/db.ts", line: 20 }, fingerprintHints: { toolInstanceId: id }, raw: {},
      humanVerdict,
    }],
  };
  await persistParsedScan(scan);
  const row = await db.query.finding.findFirst({ columns: { id: true }, where: (f, { eq }) => eq(f.title, `Finding ${id}`) });
  return row!.id;
}
const verdictsOf = (fid: string, by: "adjudicator" | "human") =>
  db.query.verdict.findMany({ where: (v, { and, eq }) => and(eq(v.findingId, fid), eq(v.decidedBy, by)) });
const agentRows = (fid: string) => verdictsOf(fid, "adjudicator");
const transcriptDir = await mkdtemp(join(tmpdir(), "hp-transcripts-"));
// An explicit `source: undefined` = no GitLab client: evidence is snippet-only, nothing leaves the process.
const offline = { source: undefined };

describe(`human precedence end to end (${usingRealPostgres() ? "real Postgres" : "PGlite"})`, () => {
  test("run --write on a human-labelled finding writes nothing and says why", async () => {
    const fid = await seed({ outcome: "refuted_fp", reasoning: "SSC Analysis = Not an Issue" });
    const sv = await adjudicateFinding(fid, "b0-single", { write: true, transcriptDir }, offline);
    expect(sv).not.toBeNull();
    expect((sv as any).writeSkipped).toContain("human verdict");
    expect(await agentRows(fid)).toHaveLength(0);
  });

  test("run --write on an unlabelled finding does write (control: the guard is not blocking everything)", async () => {
    const fid = await seed();
    await adjudicateFinding(fid, "b0-single", { write: true, transcriptDir }, offline);
    const rows = await agentRows(fid);
    expect(rows).toHaveLength(1);
    // snippet-only evidence never commits a TP/FP in production
    expect(["inconclusive", "pending"]).toContain(rows[0]!.outcome);
  });

  test("experiment mode on a human-labelled finding writes strategy_result only, never a verdict", async () => {
    const fid = await seed({ outcome: "supported_tp", reasoning: "SSC Analysis = Exploitable" });
    await adjudicateFinding(fid, "b0-single", { experimentId: `${run}-exp`, transcriptDir }, offline);
    expect(await agentRows(fid)).toHaveLength(0);
    const cells = await db.query.strategyResult.findMany({ where: (r, { and, eq }) => and(eq(r.findingId, fid), eq(r.batchLabel, `${run}-exp`)) });
    expect(cells).toHaveLength(1);
  });

  test("a human label that arrives after an agent verdict wins, and blocks every later agent write", async () => {
    const fid = await seed();
    await writeVerdict({ findingId: fid, outcome: "refuted_fp", decidedBy: "adjudicator", evidence: [{ file: "src/db.ts", line: 20 }] });
    expect(await recordHumanVerdict(fid, { outcome: "supported_tp", reasoning: "SSC Analysis = Exploitable" })).toBe(true);

    const shown = (await listFindings({ limit: 5000 })).find((f) => f.id === fid)!;
    expect(shown).toMatchObject({ verdict: "supported_tp", decidedBy: "human" });
    for (const decidedBy of ["adjudicator", "validation_agent"] as const) {
      const err = await rejectionOf(writeVerdict({ findingId: fid, outcome: "refuted_fp", decidedBy, evidence: [{ file: "src/db.ts", line: 20 }] }));
      expect(err?.message).toContain("human verdict");
    }
    const sv = await adjudicateFinding(fid, "b0-single", { write: true, transcriptDir }, offline);
    expect((sv as any).writeSkipped).toContain("human verdict");
    expect(await agentRows(fid)).toHaveLength(1); // only the pre-existing one
  });

  test("a relabelled human verdict still blocks: superseding keeps exactly one CURRENT human verdict", async () => {
    const fid = await seed({ outcome: "refuted_fp", reasoning: "SSC Analysis = Not an Issue" });
    await persistParsedScan({
      repository: { source: "gitlab", pathWithNamespace: `test/${run}-${n}` },
      scan: { toolKey: "semgrep", scanType: "sast", ingestionSource: "file", sourceRef: "ci.sarif" },
      observations: [{
        findingClass: "sast", title: `Finding ${run}-${n}`, category: "SQL Injection", cwe: "CWE-89",
        normalizedSeverity: "high", toolFindingId: `${run}-${n}`, findingLocation: { file: "src/db.ts", line: 20 },
        location: { file: "src/db.ts", line: 20 }, fingerprintHints: { toolInstanceId: `${run}-${n}` }, raw: {},
        humanVerdict: { outcome: "supported_tp", reasoning: "SSC Analysis = Exploitable" },
      }],
    });
    const humans = await verdictsOf(fid, "human");
    expect(humans.filter((h) => !h.superseded).map((h) => h.outcome)).toEqual(["supported_tp"]);
    const err = await rejectionOf(writeVerdict({ findingId: fid, outcome: "refuted_fp", decidedBy: "adjudicator", evidence: [{ file: "src/db.ts", line: 20 }] }));
    expect(err?.message).toContain("human verdict");
  });

  test.if(usingRealPostgres())("concurrent agent writes racing a human label never leave an agent verdict as the shown one", async () => {
    const fid = await seed();
    const ev = [{ file: "src/db.ts", line: 20 }];
    const results = await Promise.allSettled([
      ...Array.from({ length: 8 }, () => writeVerdict({ findingId: fid, outcome: "refuted_fp", decidedBy: "adjudicator", evidence: ev })),
      recordHumanVerdict(fid, { outcome: "supported_tp", reasoning: "SSC Analysis = Exploitable" }),
    ]);
    expect(results.at(-1)).toMatchObject({ status: "fulfilled", value: true });
    const shown = (await listFindings({ limit: 5000 })).find((f) => f.id === fid)!;
    expect(shown).toMatchObject({ verdict: "supported_tp", decidedBy: "human" });
    // once the human verdict is committed, nothing more gets through
    const err = await rejectionOf(writeVerdict({ findingId: fid, outcome: "refuted_fp", decidedBy: "adjudicator", evidence: ev }));
    expect(err?.message).toContain("human verdict");
  });
});
