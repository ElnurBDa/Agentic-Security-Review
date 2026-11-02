import type { Strategy } from "../core/types.ts";
import { asResult, classifyDirect } from "../core/steps.ts";

/** B0 — single-agent classifier. The baseline every orchestration must beat. */
const b0: Strategy = {
  meta: { key: "b0-single", title: "Single-agent classifier", badge: "base", stance: "n/a", blindFirst: false, decider: "self", multiModel: false, roles: ["classifier"], costStars: 1 },
  run: async (ctx) => asResult(await classifyDirect(ctx, { role: "classifier", label: "classify" })),
};
export default b0;
