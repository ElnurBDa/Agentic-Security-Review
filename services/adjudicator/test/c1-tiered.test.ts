import { describe, expect, test } from "bun:test";
import { runCore } from "../src/core/runner.ts";
import { tier1ClearBlocked } from "../src/strategies/c1-tiered.ts";
import { makeCase, scriptedCtx, stance, verdict } from "./helpers.ts";

const confidentFp = verdict("refuted_fp", [{ file: "src/db.ts", line: 20 }], 0.97);
const tier2Tp = {
  ah: { argument: "taint reaches the query", citations: [{ file: "src/db.ts", line: 20 }], confidence: 0.9 },
  "av-anti": stance("supported"), judge: verdict("supported_tp"),
};

describe("c1-tiered tier-1 gates (opt-in; default behaviour unchanged)", () => {
  test("default: a confident tier-1 FP clears at tier 1", async () => {
    const sv = await runCore("c1-tiered", scriptedCtx({ classifier: confidentFp }).ctx);
    expect(sv).toMatchObject({ outcome: "refuted_fp", signals: { tier: 1 } });
  });

  test("a real high-severity TP the cheap filter would close goes to tier 2 under c1ClearFloor", async () => {
    const { ctx } = scriptedCtx({ classifier: confidentFp, ...tier2Tp }, { case: makeCase({ severity: "high" }) });
    ctx.config.extra.c1ClearFloor = "high";
    const sv = await runCore("c1-tiered", ctx);
    expect(sv).toMatchObject({ outcome: "supported_tp", signals: { tier: 2, tier2: "debate" } });
  });

  test("long dataflow traces bypass tier-1 clearing under c1TraceEscalate", () => {
    const at = (severity: string, traceSteps: number, extra: object) => ({ case: makeCase({ severity, traceSteps }), config: { extra } } as any);
    expect(tier1ClearBlocked(at("low", 5, { c1TraceEscalate: 3 }))).toContain("trace");
    expect(tier1ClearBlocked(at("low", 2, { c1TraceEscalate: 3 }))).toBeUndefined();
    expect(tier1ClearBlocked(at("medium", 1, { c1ClearFloor: "high" }))).toBeUndefined();
    expect(tier1ClearBlocked(at("critical", 1, { c1ClearFloor: "high" }))).toContain("severity");
    expect(tier1ClearBlocked(at("low", 1, { c1ClearFloor: "hgih" }))).toBeDefined(); // typo fails safe
  });

  test("tier-2 can be now-blind-neutral", async () => {
    const { ctx } = scriptedCtx({
      classifier: verdict("inconclusive", []), av: stance("supported"),
      ah: tier2Tp.ah, judge: verdict("supported_tp"),
    });
    ctx.config.extra.c1Tier2 = "now";
    expect(await runCore("c1-tiered", ctx)).toMatchObject({ outcome: "supported_tp", signals: { tier: 2, tier2: "now" } });
  });
});
