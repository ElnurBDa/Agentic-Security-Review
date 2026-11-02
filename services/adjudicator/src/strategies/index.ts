/** The registry — importing a strategy module here is the ONLY edit to add/remove a strategy. */
import type { Strategy, StrategyKey } from "../core/types.ts";
import b0 from "./b0-single.ts";
import b1 from "./b1-av-only.ts";
import b2 from "./b2-ah-only.ts";
import d1 from "./d1-debate-av.ts";
import d2 from "./d2-debate-judge.ts";
import now from "./now-blind-neutral.ts";
import d4 from "./d4-converge.ts";
import d5 from "./d5-evidence-forced.ts";
import e1 from "./e1-panel.ts";
import e2 from "./e2-multimodel.ts";
import e3 from "./e3-self-consistency.ts";
import c1 from "./c1-tiered.ts";
import v1 from "./v1-ledger.ts";
import sca from "./sca-validity.ts";

export const STRATEGIES: Record<StrategyKey, Strategy> = {
  "b0-single": b0, "b1-av-only": b1, "b2-ah-only": b2,
  "d1-debate-av": d1, "d2-debate-judge": d2, "now-blind-neutral": now,
  "d4-converge": d4, "d5-evidence-forced": d5,
  "e1-panel": e1, "e2-multimodel": e2, "e3-self-consistency": e3, "c1-tiered": c1,
  "v1-ledger": v1, "sca-validity": sca,
};

export const ALL_KEYS = Object.keys(STRATEGIES) as StrategyKey[];
export function getStrategy(key: string): Strategy {
  const s = STRATEGIES[key as StrategyKey];
  if (!s) throw new Error(`unknown strategy: ${key} (known: ${ALL_KEYS.join(", ")})`);
  return s;
}
export const listStrategies = (): Strategy[] => ALL_KEYS.map((k) => STRATEGIES[k]);
