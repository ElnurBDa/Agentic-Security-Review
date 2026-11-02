import { describe, expect, test } from "bun:test";
import { productionWrite, runCore } from "../src/core/runner.ts";
import { planDisposition } from "../src/disposition/dispatch.ts";
import { scoreBatch } from "../src/experiment/metrics.ts";
import { computeEval } from "../src/experiment/groundtruth.ts";
import * as P from "../src/agents/prompts.ts";
import { makeCase, scriptedCtx, stance, verdict } from "./helpers.ts";

describe("hardening band — a real weakness that is not exploitable as deployed", () => {
  test("judge/classifier/A.V can express it; prompts define it apart from FP", () => {
    for (const p of [P.P_JUDGE, P.P_CLASSIFIER, P.P_TRIAGE]) expect(p).toContain('"hardening"');
    expect(P.P_AV).toContain('"hardening" (the weakness is really present');
  });

  test("a grounded hardening verdict stands; an ungrounded one is downgraded like TP/FP", async () => {
    expect((await runCore("b0-single", scriptedCtx({ classifier: verdict("hardening") }).ctx)).outcome).toBe("hardening");
    expect((await runCore("b0-single", scriptedCtx({ classifier: verdict("hardening", []) }).ctx)).outcome).toBe("inconclusive");
    expect((await runCore("b1-av-only", scriptedCtx({ av: stance("hardening") }).ctx)).outcome).toBe("hardening");
  });

  test("never escalated as a critical TP", async () => {
    const sv = await runCore("b0-single", scriptedCtx({ classifier: verdict("hardening") }, { case: makeCase({ severity: "critical" }) }).ctx);
    expect(sv).toMatchObject({ outcome: "hardening", escalateHuman: false });
  });

  test("production write: same evidence rules as TP/FP", () => {
    const sv = { outcome: "hardening" as const, escalateHuman: false, reasoning: "root container", citations: [{ file: "src/db.ts", line: 20 }] };
    expect(productionWrite(sv, makeCase())).toMatchObject({ write: true, outcome: "hardening" });
    expect(productionWrite(sv, makeCase({ evidenceMode: "snippet-only" }))).toMatchObject({ outcome: "inconclusive" });
  });

  test.each(["critical", "low", "info"])("disposition: %s hardening → backlog, never closed at source", (severity) => {
    const plan = planDisposition({ findingId: "f", outcome: "hardening", confidence: 0.99, escalateHuman: false, reasoning: "r", citations: [{ file: "a", line: 1 }] },
      { findingId: "f", title: "t", severity, source: "fortify-ssc", pvid: 1, issueInstanceId: "X" });
    expect(plan.route).toBe("hardening-backlog");
    expect(plan.request).toBeUndefined();
  });

  test("benchmark metrics count it separately — not inconclusive, not closure, not false alarm", () => {
    const [m] = scoreBatch([{ strategy: "s", findingId: "a", outcome: "hardening" }, { strategy: "s", findingId: "b", outcome: "inconclusive" }],
      new Map([["a", "refuted_fp"], ["b", "refuted_fp"]])).per;
    expect(m).toMatchObject({ hard: 1, inc: 1, hardOnFp: 1, incOnFp: 1, fpOnFp: 0, tpOnFp: 0, closurePct: 0 });
  });

  test("eval: hardening truth called hardening; a real TP downgraded to hardening is reported", () => {
    const truth = new Map([
      ["h", { label: "valid_not_exploitable" as const, severity: "low", split: "holdout" as const, findingClass: "sast" }],
      ["t", { label: "exploitable_tp" as const, severity: "high", split: "holdout" as const, findingClass: "sast" }],
    ]);
    const cell = (findingId: string) => ({ findingId, strategy: "s", outcome: "hardening", confidence: 0.9, citations: [{ file: "a", line: 1 }] });
    const [m] = computeEval([cell("h"), cell("t")], truth);
    expect(m!.B_tp).toMatchObject({ tpDowngradedToHardeningPct: 100, tpAutoClosePct: 0, hardening: { calledHardening: 1 } });
    expect(m!.C_abstention).toMatchObject({ backlogPct: 100, autoClosePct: 0 });
  });
});
