import type { Strategy } from "../core/types.ts";
import { adjudicate, asResult, debateRounds } from "../core/steps.ts";

/** design rule — evidence-forced debate: each round fetches a fresh code window (bounded) so the argument
 *  must be grounded in the repo, not rhetoric. Then a neutral judge decides. */
const d5: Strategy = {
  meta: { key: "d5-evidence-forced", title: "Evidence-forced debate", badge: "debate", stance: "either", blindFirst: false, decider: "judge", multiModel: false, roles: ["ah", "av-anti", "judge"], costStars: 4, caps: { maxCalls: 20, maxFetches: 8 } },
  run: async (ctx) => {
    const { exchange } = await debateRounds(ctx, { n: ctx.config.rounds, evidenceForced: true });
    const v = await adjudicate(ctx, { label: "adjudicator", exchange });
    return asResult(v, { fetches: ctx.cost.fetches });
  },
};
export default d5;
