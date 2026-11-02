import { describe, expect, test } from "bun:test";
import { groundedCitations, productionWrite, runCore } from "../src/core/runner.ts";
import { makeCase, scriptedCtx, stance, verdict } from "./helpers.ts";

describe("safety invariants (SafetyRunner)", () => {
  test("real TP with grounded evidence stands; a critical TP escalates to a human", async () => {
    const med = await runCore("b0-single", scriptedCtx({ classifier: verdict("supported_tp") }).ctx);
    expect(med).toMatchObject({ outcome: "supported_tp", escalateHuman: false });
    const crit = await runCore("b0-single", scriptedCtx({ classifier: verdict("supported_tp") }, { case: makeCase({ severity: "critical" }) }).ctx);
    expect(crit).toMatchObject({ outcome: "supported_tp", escalateHuman: true });
  });

  test("real FP with a cited compensating control stands", async () => {
    const sv = await runCore("b0-single", scriptedCtx({ classifier: verdict("refuted_fp", [{ file: "src/db.ts", line: 14, note: "parameterized query" }]) }).ctx);
    expect(sv.outcome).toBe("refuted_fp");
  });

  test("call-cap breach → inconclusive with the cap recorded", async () => {
    const { ctx } = scriptedCtx({ av: stance("supported"), ah: { argument: "x", citations: [], confidence: 0.5 }, judge: verdict("supported_tp") }, { caps: { maxCalls: 1 } });
    const sv = await runCore("now-blind-neutral", ctx);
    expect(sv.outcome).toBe("inconclusive");
    expect(sv.error).toBe("cap exceeded: maxCalls");
  });

  test("model timeout → inconclusive, and the timed-out call is still metered", async () => {
    const { ctx } = scriptedCtx({ classifier: () => new Promise(() => {}) }, { caps: { maxMs: 1000 } });
    const sv = await runCore("b0-single", ctx);
    expect(sv.outcome).toBe("inconclusive");
    expect(sv.error).toBe("cap exceeded: maxMs");
    expect(sv.cost.calls).toBe(1);
    expect(sv.cost.ms).toBeGreaterThanOrEqual(900);
  });

  test("provider error and malformed output → inconclusive, never a fabricated verdict", async () => {
    const err = await runCore("b0-single", scriptedCtx({ classifier: () => { throw new Error("HTTP 429"); } }).ctx);
    expect(err).toMatchObject({ outcome: "inconclusive", error: "HTTP 429" });
    const junk = await runCore("b0-single", scriptedCtx({ classifier: "I think it's a TP" }).ctx);
    expect(junk.outcome).toBe("inconclusive");
  });

  test("agent disagreement does not decide: d4 with opposed validators → inconclusive", async () => {
    const { ctx } = scriptedCtx({
      ah: { argument: "exploitable", citations: [{ file: "src/db.ts", line: 20 }], confidence: 0.9 },
      "av-anti": stance("contradicted"), av: stance("supported"),
    });
    expect((await runCore("d4-converge", ctx)).outcome).toBe("inconclusive");
  });
});

describe("bounded evidence retrieval", () => {
  test("truncated source: lines past the byte budget are not 'delivered' and cannot ground", async () => {
    const text = Array.from({ length: 100 }, (_, i) => `${i + 1}: ${"x".repeat(40)}`).join("\n");
    const { ctx } = scriptedCtx({}, {
      caps: { maxFetchBytes: 500 },
      case: makeCase({ windows: [] }),
      fetcher: async () => ({ file: "src/big.ts", fromLine: 1, toLine: 100, text }),
    });
    const w = await ctx.fetchCode({ file: "src/big.ts", line: 50 });
    expect(w!.toLine).toBeLessThan(100);
    expect(groundedCitations([{ file: "src/big.ts", line: w!.toLine }], ctx)).toHaveLength(1);
    expect(groundedCitations([{ file: "src/big.ts", line: 90 }], ctx)).toHaveLength(0);
  });

  test("failed retrieval returns null and adds no window; budget exhaustion returns null", async () => {
    const failed = scriptedCtx({}, { fetcher: async () => null }).ctx;
    expect(await failed.fetchCode({ file: "src/x.ts" })).toBeNull();
    expect(failed.deliveredWindows).toHaveLength(1); // only the fixture's original window
    const capped = scriptedCtx({}, { caps: { maxFetches: 0 }, fetcher: async () => ({ file: "a.ts", fromLine: 1, toLine: 2, text: "1: a" }) }).ctx;
    expect(await capped.fetchCode({ file: "a.ts" })).toBeNull();
  });
});

describe("production write policy", () => {
  const fetched = makeCase();
  const cit = [{ file: "src/db.ts", line: 20 }];
  const sv = (outcome: "supported_tp" | "refuted_fp" | "inconclusive", escalateHuman = false) => ({ outcome, escalateHuman, reasoning: "r", citations: cit });

  test("never writes over a human verdict (e.g. a previously human-dismissed finding)", () => {
    expect(productionWrite(sv("supported_tp"), { ...fetched, hasHumanVerdict: true }))
      .toEqual({ write: false, reason: expect.stringContaining("human verdict") });
  });
  test("never writes on a stale finding", () => {
    expect(productionWrite(sv("refuted_fp"), { ...fetched, stale: true })).toMatchObject({ write: false, reason: expect.stringContaining("stale") });
  });
  test("snippet-only TP/FP is recorded as inconclusive, not committed", () => {
    expect(productionWrite(sv("refuted_fp"), makeCase({ evidenceMode: "snippet-only" }))).toMatchObject({ write: true, outcome: "inconclusive" });
  });
  test("critical TP is held as pending for a human PoC", () => {
    expect(productionWrite(sv("supported_tp", true), fetched)).toMatchObject({ write: true, outcome: "pending" });
  });
  test("a grounded FP on the pinned scanned commit is written as-is", () => {
    expect(productionWrite(sv("refuted_fp"), fetched)).toMatchObject({ write: true, outcome: "refuted_fp" });
  });

  const atTip = (snippetMatch: "exact" | "fuzzy" | "mismatch" | "n/a") => makeCase({
    provenance: {
      revision: { status: "unpinned", requestedRef: "main", resolvedSha: "fff0000", basis: "tip of main" },
      windows: [{ file: "src/db.ts", fromLine: 8, toLine: 32, resolvedSha: "fff0000", pathResolution: "exact", snippetMatch }],
      missing: [], traces: 1,
    },
  });
  test("incorrect / unverifiable revision: branch-tip code that differs from the scan → inconclusive", () => {
    for (const m of ["mismatch", "fuzzy", "n/a"] as const) {
      expect(productionWrite(sv("refuted_fp"), atTip(m))).toMatchObject({ write: true, outcome: "inconclusive", reasoning: expect.stringContaining("revision-unverified") });
    }
  });
  test("branch-tip code that exactly matches the scan-time snippet is verifiable", () => {
    expect(productionWrite(sv("refuted_fp"), atTip("exact"))).toMatchObject({ write: true, outcome: "refuted_fp" });
  });
});
