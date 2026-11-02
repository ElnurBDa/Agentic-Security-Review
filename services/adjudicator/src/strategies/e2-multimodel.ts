import type { Strategy } from "../core/types.ts";
import { adjudicate, asResult, debateRounds } from "../core/steps.ts";

/** E2 — multi-model: same debate+judge choreography as #2, but roles run on DIFFERENT models
 *  (the experiment runner supplies config.roleModels, e.g. A.H=qwen3 ⇄ A.V=gpt-oss, judge pinned).
 *  Governance keeps all code-bearing roles on the trusted gateway, so this is a 2-trusted-model split. */
const e2: Strategy = {
  meta: { key: "e2-multimodel", title: "Multi-model debate + judge", badge: "robust", stance: "adversarial", blindFirst: false, decider: "judge", multiModel: true, roles: ["ah", "av-anti", "judge"], costStars: 3, caps: { maxCalls: 18 } },
  run: async (ctx) => {
    const { exchange } = await debateRounds(ctx, { n: ctx.config.rounds });
    const v = await adjudicate(ctx, { label: "adjudicator", exchange });
    const models = [...new Set(ctx.transcript.map((s) => s.model))];
    return asResult(v, { models, degraded: models.length < 2 }); // single model → not actually multi-model
  },
};
export default e2;
