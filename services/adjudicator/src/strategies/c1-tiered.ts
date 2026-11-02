import type { Strategy, StrategyContext, StrategyResult } from "../core/types.ts";
import { adjudicate, asResult, classifyDirect, debateRounds } from "../core/steps.ts";
import now from "./now-blind-neutral.ts";
import v1 from "./v1-ledger.ts";

const SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"];

/** Why tier-1 may NOT clear this finding even at high confidence (undefined = it may). Gates are
 *  opt-in config knobs so the original c1 behaviour stays the default for benchmark comparability:
 *   · c1ClearFloor: tier-1 never clears a finding at or above this severity (e.g. "high");
 *   · c1TraceEscalate: tier-1 never clears a finding whose dataflow trace has ≥ N steps. */
export function tier1ClearBlocked(ctx: Pick<StrategyContext, "case" | "config">): string | undefined {
  const { c1ClearFloor, c1TraceEscalate } = ctx.config.extra;
  if (c1ClearFloor) {
    const i = SEVERITY_ORDER.indexOf(ctx.case.severity), f = SEVERITY_ORDER.indexOf(c1ClearFloor);
    if (i === -1 || f === -1 || i <= f) return `severity ${ctx.case.severity} ≥ ${c1ClearFloor}`;
  }
  if (c1TraceEscalate && ctx.case.traceSteps >= c1TraceEscalate) return `dataflow trace ${ctx.case.traceSteps} ≥ ${c1TraceEscalate} steps`;
  return undefined;
}

/** C1 — tiered: a cheap tier-1 clears OBVIOUS false-positives at high confidence; everything it is
 *  not sure is an FP — including anything it suspects is a TP — escalates to tier-2.
 *  Tier-1 can only clear false positives; it cannot commit a true positive.
 *  Tier-2 (config.extra.c1Tier2): "debate" (default: A.H ⇄ A.V-anti + judge), "now"
 *  (now-blind-neutral) or "v1-ledger" (evidence-exchange contract). */
const c1: Strategy = {
  meta: { key: "c1-tiered", title: "Tiered filter → debate", badge: "cost", stance: "either", blindFirst: false, decider: "tier2", multiModel: false, roles: ["classifier", "ah", "av-anti", "av", "judge"], costStars: 2, caps: { maxCalls: 20 } },
  run: async (ctx) => {
    const t = await classifyDirect(ctx, { role: "classifier", label: "tier-1 FP filter" });
    const clearFp = ctx.config.extra.c1ClearFp ?? 0.9;
    // Tier-1 may only CLEAR a high-confidence false-positive. A suspected TP (or any uncertainty)
    // always falls through to tier-2 confirmation — no cheap auto-TP.
    if (t.outcome === "refuted_fp" && t.confidence >= clearFp) {
      const blocked = tier1ClearBlocked(ctx);
      if (!blocked) {
        ctx.note("tier1-cleared", "refuted_fp");
        return asResult(t, { tier: 1 });
      }
      ctx.note("tier1-clear-blocked", blocked);
    }
    const tier2 = ctx.config.extra.c1Tier2 ?? "debate";
    let r: StrategyResult;
    if (tier2 === "now") r = await now.run(ctx);
    else if (tier2 === "v1-ledger") r = await v1.run(ctx);
    else {
      const { exchange } = await debateRounds(ctx, { n: ctx.config.rounds });
      r = asResult(await adjudicate(ctx, { label: "tier-2 adjudicator", exchange }));
    }
    return { ...r, signals: { ...(r.signals ?? {}), tier: 2, tier2 } };
  },
};
export default c1;
