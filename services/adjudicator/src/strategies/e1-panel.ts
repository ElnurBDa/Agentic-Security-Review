import type { Strategy } from "../core/types.ts";
import { asResult, debateRounds, panelVote } from "../core/steps.ts";

/** E1 — one debate, then K independent judges vote; majority is the verdict. */
const e1: Strategy = {
  meta: { key: "e1-panel", title: "Judge panel (vote)", badge: "robust", stance: "adversarial", blindFirst: false, decider: "panel", multiModel: false, roles: ["ah", "av-anti", "judge"], costStars: 3, caps: { maxCalls: 24 } },
  run: async (ctx) => {
    const { exchange } = await debateRounds(ctx, { n: ctx.config.rounds });
    const panel = await panelVote(ctx, { k: ctx.config.panelK, exchange });
    const citations = panel.verdicts.filter((v) => v.outcome === panel.outcome).flatMap((v) => v.citations);
    return asResult({ outcome: panel.outcome, confidence: panel.confidence, citations, reasoning: `Panel vote ${JSON.stringify(panel.split)}` }, { split: panel.split, votes: panel.verdicts.map((v) => v.outcome) });
  },
};
export default e1;
