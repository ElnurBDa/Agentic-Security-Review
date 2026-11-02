import type { Strategy } from "../core/types.ts";
import { asResult, majority } from "../core/steps.ts";
import now from "./now-blind-neutral.ts";

/** E3 — self-consistency: run an inner strategy (default NOW) M times under the shared budget at
 *  a sampling temperature; take the majority verdict. The agreement fraction IS the stability
 *  metric. (Set config.extra.e3Temperature > 0, else runs are near-identical.) */
const e3: Strategy = {
  meta: { key: "e3-self-consistency", title: "Self-consistency (stability)", badge: "robust", stance: "neutral", blindFirst: true, decider: "majority", multiModel: false, roles: ["av", "ah", "judge"], costStars: 4, caps: { maxCalls: 60 } },
  run: async (ctx) => {
    const m = Math.max(1, ctx.config.samples);
    const runs: { outcome: ReturnType<typeof majority>["outcome"]; citations: any[] }[] = [];
    for (let i = 0; i < m; i++) {
      const r = await now.run(ctx);
      runs.push({ outcome: r.outcome, citations: r.citations });
      ctx.note(`e3-run-${i}`, r.outcome);
    }
    const maj = majority(runs.map((r) => r.outcome));
    const citations = runs.filter((r) => r.outcome === maj.outcome).flatMap((r) => r.citations);
    return asResult({ outcome: maj.outcome, confidence: maj.agreement, citations, reasoning: `Self-consistency over ${m} runs: ${JSON.stringify(maj.split)} (stability ${maj.agreement.toFixed(2)})` }, { stability: maj.agreement, split: maj.split, outcomes: runs.map((r) => r.outcome) });
  },
};
export default e3;
