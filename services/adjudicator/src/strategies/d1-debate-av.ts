import type { Strategy } from "../core/types.ts";
import { asResult, debateRounds, stanceToOutcome } from "../core/steps.ts";

/** #1 — adversarial debate (A.H pro ⇄ A.V-anti defence), n rounds, A.V self-decides. */
const d1: Strategy = {
  meta: { key: "d1-debate-av", title: "Adversarial debate — A.V decides", badge: "debate", stance: "adversarial", blindFirst: false, decider: "av", multiModel: false, roles: ["ah", "av-anti"], costStars: 3, caps: { maxCalls: 16 } },
  run: async (ctx) => {
    const { rounds } = await debateRounds(ctx, { n: ctx.config.rounds });
    const final = rounds[rounds.length - 1]?.av;
    const thr = ctx.config.extra.citationThreshold ?? 0.5;
    const outcome = final ? stanceToOutcome(final.stance, final.confidence, thr) : "inconclusive";
    return asResult({ outcome, confidence: final?.confidence ?? 0.3, citations: final?.citations ?? [], reasoning: final?.reasoning ?? "no rounds" }, { rounds: rounds.length });
  },
};
export default d1;
