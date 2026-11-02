import type { Strategy } from "../core/types.ts";
import { ahArgue, asResult } from "../core/steps.ts";

/** B2 — A.H-only (advocate alone). Measures the raw over-flag rate: A.H is pro, so it flags TP
 *  when confident, else inconclusive. */
const b2: Strategy = {
  meta: { key: "b2-ah-only", title: "A.H-only", badge: "base", stance: "pro", blindFirst: false, decider: "self", multiModel: false, roles: ["ah"], costStars: 1 },
  run: async (ctx) => {
    const ah = await ahArgue(ctx, { label: "A.H" });
    const thr = ctx.config.extra.citationThreshold ?? 0.5;
    const outcome = ah.confidence >= thr && ah.citations.length > 0 ? "supported_tp" : "inconclusive";
    return asResult({ outcome, confidence: ah.confidence, citations: ah.citations, reasoning: ah.argument });
  },
};
export default b2;
