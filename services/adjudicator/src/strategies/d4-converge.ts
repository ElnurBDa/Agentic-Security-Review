import type { Strategy } from "../core/types.ts";
import { ahArgue, asResult, avAssess, stanceToOutcome } from "../core/steps.ts";

/** design rule — converge-or-inconclusive. Each round A.H argues; an adversarial A.V and a neutral A.V
 *  each emit an outcome. Converge when the two AGREE (and it's decisive); else continue; still
 *  disagreeing at n rounds ⇒ inconclusive (route to a human). */
const d4: Strategy = {
  meta: { key: "d4-converge", title: "Converge-or-inconclusive", badge: "debate", stance: "either", blindFirst: false, decider: "consensus", multiModel: false, roles: ["ah", "av-anti", "av"], costStars: 2, caps: { maxCalls: 14 } },
  run: async (ctx) => {
    const thr = ctx.config.extra.citationThreshold ?? 0.5;
    const parts: string[] = [];
    for (let i = 1; i <= ctx.config.rounds; i++) {
      const extra = parts.length ? `Prior exchange:\n${parts.join("\n")}` : "";
      const ah = await ahArgue(ctx, { label: `A.H round ${i}`, extra });
      parts.push(`A.H (round ${i}): ${ah.argument}`);
      const anti = await avAssess(ctx, { adversarial: true, label: `A.V-anti round ${i}`, extra: `${extra}\nA.H: ${ah.argument}` });
      const neut = await avAssess(ctx, { adversarial: false, label: `A.V-neutral round ${i}`, extra: `${extra}\nA.H: ${ah.argument}` });
      const oA = stanceToOutcome(anti.stance, anti.confidence, thr);
      const oN = stanceToOutcome(neut.stance, neut.confidence, thr);
      parts.push(`A.V-anti → ${oA}; A.V-neutral → ${oN}`);
      if (oA === oN && oA !== "inconclusive") {
        ctx.note("converged", { round: i, outcome: oA });
        return asResult({ outcome: oA, confidence: Math.min(anti.confidence, neut.confidence), citations: [...anti.citations, ...neut.citations], reasoning: `Converged at round ${i}: ${neut.reasoning}` }, { convergedRound: i });
      }
    }
    return asResult({ outcome: "inconclusive", confidence: 0.4, citations: [], reasoning: `No convergence in ${ctx.config.rounds} rounds → human.` }, { convergedRound: null });
  },
};
export default d4;
