import type { Strategy } from "../core/types.ts";
import { asResult, avAssess, stanceToOutcome } from "../core/steps.ts";

/** B1 — A.V-only (neutral validator, no advocate). */
const b1: Strategy = {
  meta: { key: "b1-av-only", title: "A.V-only", badge: "base", stance: "neutral", blindFirst: false, decider: "av", multiModel: false, roles: ["av"], costStars: 1 },
  run: async (ctx) => {
    const av = await avAssess(ctx, { label: "A.V" });
    const thr = ctx.config.extra.citationThreshold ?? 0.5;
    return asResult({ outcome: stanceToOutcome(av.stance, av.confidence, thr), confidence: av.confidence, citations: av.citations, reasoning: av.reasoning });
  },
};
export default b1;
