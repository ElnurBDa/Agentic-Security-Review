import { describe, expect, test } from "bun:test";
import { mkdtemp, readFile, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  cohenKappa, computeEval, consensus, groupKeyOf, parseCsv, parseLabelSheet, SHEET_COLUMNS, splitOf, toCsv, wilson,
  type EvalCell, type EvalTruth,
} from "../src/experiment/groundtruth.ts";
import { disagreements, gtImport, gtSheet, truthTable } from "../src/experiment/gt-cli.ts";
import { db, schema } from "@agentic-security-review/ingestion/db";
import { listEvalRuns, writeStrategyResult } from "@agentic-security-review/ingestion/queries";

describe("frozen tune/holdout split", () => {
  test("deterministic, and a whole (repo, category) group lands on one side", () => {
    const k = groupKeyOf({ repositoryId: "r1", category: "SQL Injection" });
    expect(splitOf(k)).toBe(splitOf(k));
    expect(groupKeyOf({ repositoryId: "r1", category: "sql injection" })).toBe(k);
  });
  test("≈30 % of groups go to tune", () => {
    const keys = Array.from({ length: 2000 }, (_, i) => `repo${i % 50}|cat${i}`);
    const tune = keys.filter((k) => splitOf(k) === "tune").length / keys.length;
    expect(tune).toBeGreaterThan(0.26);
    expect(tune).toBeLessThan(0.34);
  });
});

describe("reviewer agreement", () => {
  const L = (role: "primary" | "secondary" | "adjudicator", label: any) => ({ findingId: "f", reviewer: role, role, label });
  test("consensus: agreed / adjudicated / disputed / single", () => {
    expect(consensus([L("primary", "context_fp"), L("secondary", "context_fp")])).toEqual({ label: "context_fp", status: "agreed" });
    expect(consensus([L("primary", "context_fp"), L("secondary", "exploitable_tp")])).toEqual({ label: null, status: "disputed" });
    expect(consensus([L("primary", "context_fp"), L("secondary", "exploitable_tp"), L("adjudicator", "exploitable_tp")])).toEqual({ label: "exploitable_tp", status: "adjudicated" });
    expect(consensus([L("primary", "scanner_fp")])).toEqual({ label: "scanner_fp", status: "single" });
  });
  test("Cohen's κ: perfect = 1, chance-level ≈ 0", () => {
    expect(cohenKappa([["context_fp", "context_fp"], ["exploitable_tp", "exploitable_tp"]])).toBe(1);
    const k = cohenKappa([["context_fp", "context_fp"], ["context_fp", "exploitable_tp"], ["exploitable_tp", "context_fp"], ["exploitable_tp", "exploitable_tp"]])!;
    expect(Math.abs(k)).toBeLessThan(1e-9);
  });
  test("Wilson CI: recall 0.9 on 60 TPs ≈ [0.80, 0.95] (assessment §8)", () => {
    const [lo, hi] = wilson(54, 60)!;
    expect(lo).toBeCloseTo(0.80, 1);
    expect(hi).toBeCloseTo(0.95, 1);
  });
});

describe("blind review sheet", () => {
  test("the sheet carries no agent output", () => {
    for (const c of SHEET_COLUMNS) expect(c).not.toMatch(/outcome|verdict|strategy|reasoning|confidence|agent/);
  });
  test("CSV round-trips quotes, commas and newlines", () => {
    const rows = [{ a: 'say "hi", ok', b: "line1\nline2" }];
    expect(parseCsv(toCsv(rows, ["a", "b"]))).toEqual([{ a: 'say "hi", ok', b: "line1\nline2" }]);
  });
  test("label sheet validation: blank rows skipped, bad labels reported", () => {
    const id = "00000000-0000-0000-0000-0000000000aa";
    const csv = toCsv([{ finding_id: id, label: "context_fp", evidence_file: "a.ts", evidence_line: "4" }, { finding_id: id, label: "" }, { finding_id: id, label: "maybe" }],
      ["finding_id", "label", "evidence_file", "evidence_line"]);
    const r = parseLabelSheet(csv);
    expect(r.rows).toEqual([{ findingId: id, label: "context_fp", scaValidity: undefined, rationale: undefined, commitSha: undefined, evidence: [{ file: "a.ts", line: 4 }] }]);
    expect(r.errors).toHaveLength(1);
  });
  test("disagreement pool = TP-vs-FP splits between two strategies only", () => {
    const rows = [
      { findingId: "1", strategy: "b0", outcome: "refuted_fp" }, { findingId: "1", strategy: "now", outcome: "supported_tp" },
      { findingId: "2", strategy: "b0", outcome: "refuted_fp" }, { findingId: "2", strategy: "now", outcome: "inconclusive" },
      { findingId: "3", strategy: "b0", outcome: "refuted_fp", error: "429" }, { findingId: "3", strategy: "now", outcome: "supported_tp" },
    ];
    expect(disagreements(rows, "b0", "now")).toEqual(["1"]);
  });
});

describe("metrics A–E with explicit denominators", () => {
  const truth = new Map<string, EvalTruth>([
    ["tp1", { label: "exploitable_tp", severity: "high", split: "holdout", findingClass: "sast" }],
    ["tp2", { label: "exploitable_tp", severity: "low", split: "holdout", findingClass: "sast" }],
    ["fp1", { label: "context_fp", severity: "low", split: "holdout", findingClass: "sast" }],
    ["fp2", { label: "scanner_fp", severity: "low", split: "holdout", findingClass: "sast" }],
    ["h1", { label: "valid_not_exploitable", severity: "info", split: "holdout", findingClass: "sast" }],
    ["tune1", { label: "context_fp", severity: "low", split: "tune", findingClass: "sast" }],
  ]);
  const cell = (findingId: string, outcome: string, over: Partial<EvalCell> = {}): EvalCell =>
    ({ findingId, strategy: "s", outcome, confidence: 0.9, citations: [{ file: "a", line: 1 }], tokens: 1000, llmCalls: 2, latencyMs: 100, ...over });
  const [m] = computeEval([
    cell("tp1", "supported_tp"), cell("tp2", "refuted_fp"),                     // one TP found, one TP auto-closed
    cell("fp1", "refuted_fp"), cell("fp2", "supported_tp", { error: "maxMs" }), // failed cell → inconclusive
    cell("h1", "supported_tp"), cell("tune1", "refuted_fp"),
  ], truth);

  test("holdout only by default — tune findings never leak into the score", () => {
    expect(m!.denominators).toMatchObject({ cells: 5, confirmedTp: 2, confirmedFp: 2, hardening: 1 });
  });
  test("A: closure and false-alarm over all confirmed FPs (failed cell = inconclusive)", () => {
    expect(m!.A_knownFp).toEqual({ closurePct: 50, falseAlarmPct: 0, hardeningPct: 0, inconclusivePct: 50 });
  });
  test("B: recall, TP auto-close (the safety metric) with CIs, precision", () => {
    expect(m!.B_tp).toMatchObject({ recallPct: 50, tpAutoClosePct: 50, precisionPct: 50, hardening: { calledTp: 1 } });
    expect(m!.B_tp.recallCI95).toHaveLength(2);
  });
  test("C: routing uses the real disposition rules (low FP auto-closes; high/critical/TP → human)", () => {
    expect(m!.C_abstention).toMatchObject({ failedPct: 20, autoClosePct: 40, humanRoutePct: 60 });
  });
  test("E: cost per correct verdict", () => {
    expect(m!.E_cost).toMatchObject({ avgTokens: 1000, tokensPerCorrectVerdict: 2500 });
  });
});

describe("end-to-end on a real database (PGlite): sheet → blind labels → consensus → eval", () => {
  test("labels from two reviewers become consensus truth; eval logs the holdout access", async () => {
    const { repository, finding } = schema;
    const [repo] = await db.insert(repository).values({ pathWithNamespace: "example/demo" }).returning();
    const fs = await db.insert(finding).values([
      { repositoryId: repo!.id, fingerprint: "a", findingClass: "sast", title: "SQLi", category: "SQL Injection", normalizedSeverity: "high" },
      { repositoryId: repo!.id, fingerprint: "b", findingClass: "sast", title: "XSS", category: "XSS", normalizedSeverity: "low" },
    ]).returning();
    const [f1, f2] = fs.map((f) => f.id);
    const dir = await mkdtemp(join(tmpdir(), "gt-"));
    const sheet = join(dir, "sheet.csv");
    await gtSheet({ ids: `${f1},${f2}`, out: sheet });
    const blank = await readFile(sheet, "utf8");
    expect(blank).not.toMatch(/supported_tp|refuted_fp/);

    const fill = (labels: Record<string, string>) => parseCsv(blank).map((r) => ({ ...r, label: labels[r.finding_id!] ?? "" }));
    const cols = [...SHEET_COLUMNS];
    await writeFile(join(dir, "p.csv"), toCsv(fill({ [f1!]: "exploitable_tp", [f2!]: "context_fp" }), cols));
    await writeFile(join(dir, "s.csv"), toCsv(fill({ [f1!]: "exploitable_tp", [f2!]: "scanner_fp" }), cols));
    await gtImport({ file: join(dir, "p.csv"), reviewer: "alice", role: "primary" });
    await gtImport({ file: join(dir, "s.csv"), reviewer: "bob", role: "secondary" });

    const { truth } = await truthTable();
    expect(truth.get(f1!)).toMatchObject({ label: "exploitable_tp", status: "agreed" });
    expect(truth.has(f2!)).toBe(false); // disputed until an adjudicator labels it

    await writeStrategyResult({ batchLabel: "gt-e2e", findingId: f1!, strategy: "b0-single", repeat: 0, outcome: "supported_tp", confidence: 0.9 });
    const { evalBatch } = await import("../src/experiment/gt-cli.ts");
    await evalBatch({ batch: "gt-e2e", split: "all", purpose: "test" });
    expect((await listEvalRuns()).some((r) => r.batchLabel === "gt-e2e" && r.split === "all")).toBe(true);
  });
});
