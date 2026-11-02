import type { Strategy } from "../core/types.ts";
import { adjudicate, asResult, ahArgue, avAssess } from "../core/steps.ts";

/** NOW — the current design: A.V commits BLIND first (neutral), then A.H argues once, A.V
 *  revises, a separate adjudicator rules. Anchoring-resistant + neutral framing. */
const now: Strategy = {
  meta: { key: "now-blind-neutral", title: "Blind-neutral A.V + adjudicator", badge: "core", stance: "neutral", blindFirst: true, decider: "judge", multiModel: false, roles: ["av", "ah", "judge"], costStars: 2, caps: { maxCalls: 10 } },
  run: async (ctx) => {
    const avInit = await avAssess(ctx, { label: "A.V-initial (blind)" });
    const ah = await ahArgue(ctx, { label: "A.H" });
    const avFinal = await avAssess(ctx, { label: "A.V-final", extra: `Your earlier (blind) assessment: ${JSON.stringify(avInit)}\n\nA.H's argument: ${JSON.stringify(ah)}` });
    const exchange = `A.V initial (blind): [${avInit.stance}] ${avInit.reasoning}\nA.H: ${ah.argument}\nA.V final: [${avFinal.stance}] ${avFinal.reasoning}`;
    const v = await adjudicate(ctx, { label: "adjudicator", exchange });
    return asResult(v, { avInitStance: avInit.stance, avFinalStance: avFinal.stance });
  },
};
export default now;
