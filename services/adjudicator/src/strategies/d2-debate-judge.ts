import type { Strategy } from "../core/types.ts";
import { adjudicate, asResult, debateRounds } from "../core/steps.ts";

/** #2 — adversarial debate n rounds, then a separate neutral judge decides. */
const d2: Strategy = {
  meta: { key: "d2-debate-judge", title: "Adversarial debate + judge", badge: "debate", stance: "adversarial", blindFirst: false, decider: "judge", multiModel: false, roles: ["ah", "av-anti", "judge"], costStars: 3, caps: { maxCalls: 18 } },
  run: async (ctx) => {
    const { exchange } = await debateRounds(ctx, { n: ctx.config.rounds });
    const v = await adjudicate(ctx, { label: "adjudicator", exchange });
    return asResult(v);
  },
};
export default d2;
