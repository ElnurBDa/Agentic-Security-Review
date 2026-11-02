/**
 * Real-database tests (PGlite = Postgres in WASM, all migrations applied): human-verdict history,
 * the agent-over-human guard, the dashboard's verdict choice, and stale-finding detection.
 */
import { describe, expect, test } from "bun:test";
import { and, eq } from "drizzle-orm";
import { db, schema } from "../src/db/index.ts";
import { persistParsedScan, recordHumanVerdict } from "../src/pipeline/upsert.ts";
import { isStaleFinding, listFindings, writeVerdict } from "../src/db/queries.ts";
import type { CanonicalObservation, ParsedScan } from "../src/adapters/types.ts";
import { rejectionOf } from "./pg.ts";

const { verdict, finding } = schema;
let n = 0;
const obs = (id: string, over: Partial<CanonicalObservation> = {}): CanonicalObservation => ({
  findingClass: "sast", title: `Finding ${id}`, category: "SQL Injection", cwe: "CWE-89",
  normalizedSeverity: "high", toolFindingId: id, findingLocation: { file: "a.ts", line: 1 },
  location: { file: "a.ts", line: 1 }, fingerprintHints: { toolInstanceId: id }, raw: {}, ...over,
});
const scanOf = (repo: string, observations: CanonicalObservation[], sourceRef = "ci.sarif"): ParsedScan => ({
  repository: { source: "gitlab", pathWithNamespace: repo },
  scan: { toolKey: "semgrep", scanType: "sast", ingestionSource: "file", sourceRef },
  observations,
});
async function findingId(_repo: string, toolId: string): Promise<string> {
  const rows = await db.select({ id: finding.id, title: finding.title }).from(finding);
  return rows.find((r) => r.title === `Finding ${toolId}`)!.id;
}
const humanRows = (fid: string) => db.select().from(verdict).where(and(eq(verdict.findingId, fid), eq(verdict.decidedBy, "human")));

describe("human verdict history (re-ingest)", () => {
  test("same label re-ingested → no new row; changed label → old superseded, one current", async () => {
    const repo = `r${++n}`;
    await persistParsedScan(scanOf(repo, [obs("h1", { humanVerdict: { outcome: "refuted_fp", reasoning: "SSC Analysis = Not an Issue" } })]));
    const fid = await findingId(repo, "h1");
    await persistParsedScan(scanOf(repo, [obs("h1", { humanVerdict: { outcome: "refuted_fp", reasoning: "SSC Analysis = Not an Issue" } })]));
    expect(await humanRows(fid)).toHaveLength(1);

    await persistParsedScan(scanOf(repo, [obs("h1", { humanVerdict: { outcome: "supported_tp", reasoning: "SSC Analysis = Exploitable" } })]));
    const rows = await humanRows(fid);
    expect(rows).toHaveLength(2);
    expect(rows.filter((r) => !r.superseded).map((r) => r.outcome)).toEqual(["supported_tp"]);
  });

  test("the partial unique index still forbids two CURRENT human verdicts", async () => {
    const repo = `r${++n}`;
    await persistParsedScan(scanOf(repo, [obs("h2")]));
    const fid = await findingId(repo, "h2");
    await db.insert(verdict).values({ findingId: fid, outcome: "refuted_fp", decidedBy: "human" });
    expect(await rejectionOf(db.insert(verdict).values({ findingId: fid, outcome: "supported_tp", decidedBy: "human" }).execute())).toBeInstanceOf(Error);
    expect(await recordHumanVerdict(fid, { outcome: "refuted_fp" })).toBe(false);
  });
});

describe("agent verdicts never land over a human verdict", () => {
  test("writeVerdict refuses an adjudicator verdict on a human-labelled finding; allows it otherwise", async () => {
    const repo = `r${++n}`;
    await persistParsedScan(scanOf(repo, [obs("g1", { humanVerdict: { outcome: "refuted_fp" } }), obs("g2")]));
    const labelled = await findingId(repo, "g1"), open = await findingId(repo, "g2");
    const ev = [{ file: "a.ts", line: 1 }];
    expect((await rejectionOf(writeVerdict({ findingId: labelled, outcome: "supported_tp", decidedBy: "adjudicator", evidence: ev })))?.message).toContain("human verdict");
    const row = await writeVerdict({ findingId: open, outcome: "refuted_fp", decidedBy: "adjudicator", evidence: ev,
      commitSha: "abc1234", provenance: { revision: { status: "pinned" } } });
    expect(row).toMatchObject({ commitSha: "abc1234", provenance: { revision: { status: "pinned" } } });
  });

  test("dashboard shows the human verdict even when an agent verdict is newer", async () => {
    const repo = `r${++n}`;
    await persistParsedScan(scanOf(repo, [obs("d1")]));
    const fid = await findingId(repo, "d1");
    await db.insert(verdict).values({ findingId: fid, outcome: "refuted_fp", decidedBy: "human" });
    await db.insert(verdict).values({ findingId: fid, outcome: "supported_tp", decidedBy: "adjudicator", createdAt: new Date(Date.now() + 60_000) });
    const row = (await listFindings({ limit: 2000 })).find((f) => f.id === fid)!;
    expect(row).toMatchObject({ verdict: "refuted_fp", decidedBy: "human" });
  });

  test("hardening is a valid outcome and, like TP/FP, needs evidence", async () => {
    const repo = `r${++n}`;
    await persistParsedScan(scanOf(repo, [obs("k1")]));
    const fid = await findingId(repo, "k1");
    expect((await rejectionOf(writeVerdict({ findingId: fid, outcome: "hardening", decidedBy: "adjudicator" })))?.message).toContain("evidence");
    expect(await writeVerdict({ findingId: fid, outcome: "hardening", decidedBy: "adjudicator", evidence: [{ file: "Dockerfile", line: 4 }] })).toMatchObject({ outcome: "hardening" });
  });

  test("a TP/FP without evidence is refused", async () => {
    const repo = `r${++n}`;
    await persistParsedScan(scanOf(repo, [obs("e1")]));
    expect((await rejectionOf(writeVerdict({ findingId: await findingId(repo, "e1"), outcome: "refuted_fp", decidedBy: "adjudicator" })))?.message).toContain("evidence");
  });
});

describe("stale findings", () => {
  test("absent from the newest scan of its source → stale; still present → not stale", async () => {
    const repo = `r${++n}`;
    await persistParsedScan(scanOf(repo, [obs("s1"), obs("s2")]));
    await new Promise((r) => setTimeout(r, 5)); // distinct ingested_at
    await persistParsedScan(scanOf(repo, [obs("s2")]));   // s1 fixed / no longer reported
    expect(await isStaleFinding(await findingId(repo, "s1"))).toBe(true);
    expect(await isStaleFinding(await findingId(repo, "s2"))).toBe(false);
  });

  test("a scan of a DIFFERENT source (other upload name) does not make it stale", async () => {
    const repo = `r${++n}`;
    await persistParsedScan(scanOf(repo, [obs("s3")], "semgrep.sarif"));
    await new Promise((r) => setTimeout(r, 5));
    await persistParsedScan(scanOf(repo, [obs("s4")], "other.sarif"));
    expect(await isStaleFinding(await findingId(repo, "s3"))).toBe(false);
  });
});
