/**
 * Named strategy variants for the held-out comparison (assessment §7). A variant is a registered
 * strategy + config knobs, persisted under its own label (e.g. "c1-tiered@gated") so several
 * variants of one strategy can share a batch without overwriting each other's cells.
 */
import type { StrategyConfig, StrategyKey } from "../core/types.ts";
import { ALL_KEYS } from "../strategies/index.ts";

export interface StrategySpec { label: string; base: StrategyKey; extra: StrategyConfig["extra"] }

const GATES = { c1ClearFloor: "high", c1TraceEscalate: 3 } as const;

export const VARIANTS: Record<string, { base: StrategyKey; extra: StrategyConfig["extra"]; title: string }> = {
  "c1-tiered@now": { base: "c1-tiered", extra: { c1Tier2: "now" }, title: "S2 — c1 tier-1 FP filter → now-blind-neutral" },
  "c1-tiered@gated": { base: "c1-tiered", extra: { c1Tier2: "now", ...GATES }, title: "S3 — S2 + tier-1 may not clear high/critical or ≥3-step traces" },
  "c1-tiered@gated-ledger": { base: "c1-tiered", extra: { c1Tier2: "v1-ledger", ...GATES }, title: "S4 — S3 with the evidence-ledger tier-2" },
};

/** The candidate architectures by their assessment names. */
export const ALIASES: Record<string, string> = {
  S0: "now-blind-neutral", S1: "c1-tiered", S2: "c1-tiered@now", S3: "c1-tiered@gated", S4: "c1-tiered@gated-ledger",
};

/** Strategy suites: "comparison" = §7 candidates + the d1 control + the b0 baseline + v1-ledger. */
export const SUITES: Record<string, string[]> = {
  comparison: ["S0", "S1", "S2", "S3", "S4", "d1-debate-av", "b0-single", "v1-ledger"],
  // "all" = every HA/VA choreography (sca-validity only applies to SCA findings — name it explicitly)
  all: ALL_KEYS.filter((k) => k !== "sca-validity"),
};

export function resolveStrategySpec(token: string): StrategySpec {
  const name = ALIASES[token] ?? token;
  const v = VARIANTS[name];
  if (v) return { label: name, base: v.base, extra: v.extra };
  if ((ALL_KEYS as string[]).includes(name)) return { label: name, base: name as StrategyKey, extra: {} };
  throw new Error(`unknown strategy/variant "${token}" (strategies: ${ALL_KEYS.join(", ")}; variants: ${Object.keys(VARIANTS).join(", ")}; aliases: ${Object.keys(ALIASES).join(", ")}; suites: ${Object.keys(SUITES).join(", ")})`);
}

/** Expand suites / aliases / variants into a de-duplicated list of runnable specs. */
export function expandStrategies(tokens: string[]): StrategySpec[] {
  const out = new Map<string, StrategySpec>();
  for (const t of tokens.flatMap((x) => SUITES[x] ?? [x])) { const s = resolveStrategySpec(t); out.set(s.label, s); }
  return [...out.values()];
}

/** Illustrative per-cell budgets derived from maximum model-call counts. */
export const FALLBACK_TOKENS: Partial<Record<string, number>> = {
  "b0-single": 3000, "b1-av-only": 3000, "b2-ah-only": 3000, "c1-tiered": 18000,
  "d1-debate-av": 12000, "d2-debate-judge": 15000, "d4-converge": 18000,
  "d5-evidence-forced": 15000, "e1-panel": 21000, "e2-multimodel": 15000,
  "e3-self-consistency": 60000, "now-blind-neutral": 12000,
};

/** Rough cost of an experiment BEFORE spending anything: cells × measured or illustrative per-cell tokens. Variants
 *  use their base strategy's figure; a strategy never measured (e.g. v1-ledger) uses the NOW figure
 *  and is flagged. This is an estimate for an approval decision, not a guarantee. */
export function estimateCost(specs: StrategySpec[], findings: number, measured: Map<string, { tokens: number; ms: number }>, concurrency = 3) {
  const per = specs.map((s) => {
    const m = measured.get(s.label) ?? measured.get(s.base);
    const fb = FALLBACK_TOKENS[s.base];
    const tokens = m?.tokens ?? fb ?? FALLBACK_TOKENS["now-blind-neutral"]!;
    const source = m ? "reference batch" : fb ? "illustrative budget" : "UNMEASURED — assumed ≈ now-blind-neutral";
    return { label: s.label, cells: findings, avgTokens: Math.round(tokens), totalTokens: Math.round(tokens * findings), avgMs: m?.ms ?? null, source };
  });
  const totalTokens = per.reduce((a, p) => a + p.totalTokens, 0);
  const wallMs = per.reduce((a, p) => a + (p.avgMs ?? 45_000) * p.cells, 0) / Math.max(1, concurrency);
  return { findings, cells: findings * specs.length, perStrategy: per, totalTokens, approxWallHours: +(wallMs / 3_600_000).toFixed(1) };
}
