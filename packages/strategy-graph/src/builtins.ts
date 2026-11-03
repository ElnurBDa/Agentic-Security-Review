/**
 * The built-in strategies as data: metadata for the catalog, a cost profile for estimates, and a
 * graph template that (where `exact`) reproduces the hand-written module step for step — the
 * composer's parity test runs each exact template against the real module under a scripted LLM.
 *
 * Profiles are illustrative budgets (3,000 tokens and 15 seconds per call), not measurements.
 */
import type { AgentRole, StrategyBadge } from "@agentic-security-review/domain";
import { type CallRange, GRAPH_SCHEMA_VERSION, type GraphEdge, type GraphNode, type StrategyGraph } from "./types.ts";

export interface BuiltinProfile {
  calls: CallRange;
  avgTokens: number;
  avgMs: number;
  /** Illustrative estimate, not a measured benchmark. */
  basis: "estimate";
}

export interface BuiltinStrategy {
  key: string;
  title: string;
  summary: string;
  badge: StrategyBadge;
  decider: string;
  roles: readonly AgentRole[];
  findingClasses: "sast" | "sca" | "any";
  profile: BuiltinProfile;
  /** true when the template graph is behaviourally identical to the module (parity-tested). */
  exact: boolean;
  template: StrategyGraph;
}

const m = (min: number, typical: number, max: number): CallRange => ({ min, typical, max });

// ─── template construction helpers ─────────────────────────────────────────────
type Step = Omit<GraphNode, "id"> & { id?: string };

/** start → steps… → verdict, ids s0…sN. */
export function linear(steps: Step[]): StrategyGraph {
  const nodes: GraphNode[] = [{ id: "start", kind: "start" }];
  for (const [i, s] of steps.entries()) nodes.push({ ...s, id: s.id ?? `s${i + 1}` } as GraphNode);
  nodes.push({ id: "verdict", kind: "verdict" });
  const edges: GraphEdge[] = nodes.slice(1).map((n, i) => ({ id: `e${i + 1}`, source: nodes[i]!.id, target: n.id }));
  return { schemaVersion: GRAPH_SCHEMA_VERSION, nodes, edges };
}

const c1Template = (): StrategyGraph => ({
  schemaVersion: GRAPH_SCHEMA_VERSION,
  nodes: [
    { id: "start", kind: "start" },
    { id: "tier1", kind: "classify", title: "Tier-1 FP filter", params: { role: "classifier", label: "tier-1 FP filter" } },
    {
      id: "gate",
      kind: "gate",
      title: "Clear obvious FP?",
      params: { outcomes: ["refuted_fp"], minConfidence: 0.9, blockAtOrAbove: null, blockTraceStepsAtLeast: null },
    },
    { id: "cleared", kind: "verdict", title: "Cleared at tier 1" },
    { id: "debate", kind: "debate", params: { rounds: null, evidenceForced: false } },
    { id: "judge", kind: "judge", params: { label: "tier-2 adjudicator" } },
    { id: "verdict", kind: "verdict" },
  ],
  edges: [
    { id: "e1", source: "start", target: "tier1" },
    { id: "e2", source: "tier1", target: "gate" },
    { id: "e3", source: "gate", sourcePort: "yes", target: "cleared" },
    { id: "e4", source: "gate", sourcePort: "no", target: "debate" },
    { id: "e5", source: "debate", target: "judge" },
    { id: "e6", source: "judge", target: "verdict" },
  ],
});

const nowSteps: Step[] = [
  {
    kind: "assess",
    title: "A.V initial (blind)",
    params: { stance: "neutral", context: "blind", label: "A.V-initial (blind)", speaker: "A.V initial (blind)" },
  },
  { kind: "argue", params: { context: "none", label: "A.H", speaker: "A.H" } },
  {
    kind: "assess",
    title: "A.V final (revise)",
    params: { stance: "neutral", context: "revise", label: "A.V-final", speaker: "A.V final" },
  },
  { kind: "judge", params: { label: "adjudicator" } },
];

export const BUILTIN_STRATEGIES: readonly BuiltinStrategy[] = [
  {
    key: "b0-single",
    title: "Single-agent classifier",
    badge: "base",
    decider: "self",
    roles: ["classifier"],
    findingClasses: "any",
    summary: "One agent labels the finding in a single classification pass.",
    profile: { calls: m(1, 1, 1), avgTokens: 3000, avgMs: 15000, basis: "estimate" },
    exact: true,
    template: linear([{ kind: "classify", params: { role: "classifier", label: "classify" } }]),
  },
  {
    key: "b1-av-only",
    title: "A.V-only",
    badge: "base",
    decider: "av",
    roles: ["av"],
    findingClasses: "any",
    summary: "Only the neutral validator assesses — no advocate.",
    profile: { calls: m(1, 1, 1), avgTokens: 3000, avgMs: 15000, basis: "estimate" },
    exact: true,
    template: linear([{ kind: "assess", params: { stance: "neutral", context: "blind", label: "A.V", speaker: "A.V" } }]),
  },
  {
    key: "b2-ah-only",
    title: "A.H-only",
    badge: "base",
    decider: "self",
    roles: ["ah"],
    findingClasses: "any",
    summary: "The advocate alone — measures the raw over-flag rate a validator must correct.",
    profile: { calls: m(1, 1, 1), avgTokens: 3000, avgMs: 15000, basis: "estimate" },
    exact: true,
    template: linear([{ kind: "builtin", params: { strategy: "b2-ah-only", samples: 1 } }]),
  },
  {
    key: "d1-debate-av",
    title: "Adversarial debate — A.V decides",
    badge: "debate",
    decider: "av",
    roles: ["ah", "av-anti"],
    findingClasses: "any",
    summary: "A.H ⇄ A.V-anti for n rounds; the defence rules (judge in its own case).",
    profile: { calls: m(4, 4, 4), avgTokens: 12000, avgMs: 60000, basis: "estimate" },
    exact: true,
    template: linear([{ kind: "debate", params: { rounds: null, evidenceForced: false } }]),
  },
  {
    key: "d2-debate-judge",
    title: "Adversarial debate + judge",
    badge: "debate",
    decider: "judge",
    roles: ["ah", "av-anti", "judge"],
    findingClasses: "any",
    summary: "The same debate, then a separate neutral judge rules.",
    profile: { calls: m(5, 5, 5), avgTokens: 15000, avgMs: 75000, basis: "estimate" },
    exact: true,
    template: linear([
      { kind: "debate", params: { rounds: null, evidenceForced: false } },
      { kind: "judge", params: { label: "adjudicator" } },
    ]),
  },
  {
    key: "now-blind-neutral",
    title: "Blind-neutral A.V + adjudicator",
    badge: "core",
    decider: "judge",
    roles: ["av", "ah", "judge"],
    findingClasses: "any",
    summary: "A.V commits blind, A.H argues once, A.V revises, an adjudicator rules.",
    profile: { calls: m(4, 4, 4), avgTokens: 12000, avgMs: 60000, basis: "estimate" },
    exact: true,
    template: linear(nowSteps),
  },
  {
    key: "d4-converge",
    title: "Converge-or-inconclusive",
    badge: "debate",
    decider: "consensus",
    roles: ["ah", "av-anti", "av"],
    findingClasses: "any",
    summary: "Stop when an adversarial and a neutral A.V agree; persistent disagreement goes to a human.",
    profile: { calls: m(3, 6, 6), avgTokens: 18000, avgMs: 90000, basis: "estimate" },
    exact: true,
    template: linear([{ kind: "converge", params: { rounds: null } }]),
  },
  {
    key: "d5-evidence-forced",
    title: "Evidence-forced debate",
    badge: "debate",
    decider: "judge",
    roles: ["ah", "av-anti", "judge"],
    findingClasses: "any",
    summary: "Every round fetches fresh code (bounded), so the debate is grounded in the repo, not rhetoric.",
    profile: { calls: m(5, 5, 5), avgTokens: 15000, avgMs: 75000, basis: "estimate" },
    exact: true,
    template: linear([
      { kind: "debate", params: { rounds: null, evidenceForced: true } },
      { kind: "judge", params: { label: "adjudicator" } },
    ]),
  },
  {
    key: "c1-tiered",
    title: "Tiered filter → debate",
    badge: "cost",
    decider: "tier2",
    roles: ["classifier", "ah", "av-anti", "judge"],
    findingClasses: "any",
    summary:
      "A cheap tier-1 clears obvious FPs only; everything else escalates to debate + judge.",
    profile: { calls: m(1, 6, 6), avgTokens: 18000, avgMs: 90000, basis: "estimate" },
    exact: true,
    template: c1Template(),
  },
  {
    key: "e1-panel",
    title: "Judge panel (vote)",
    badge: "robust",
    decider: "panel",
    roles: ["ah", "av-anti", "judge"],
    findingClasses: "any",
    summary: "One debate, then K judges vote. Reserve for high-severity / contested findings.",
    profile: { calls: m(7, 7, 7), avgTokens: 21000, avgMs: 105000, basis: "estimate" },
    exact: true,
    template: linear([
      { kind: "debate", params: { rounds: null, evidenceForced: false } },
      { kind: "panel", params: { k: null } },
    ]),
  },
  {
    key: "e2-multimodel",
    title: "Multi-model debate + judge",
    badge: "robust",
    decider: "judge",
    roles: ["ah", "av-anti", "judge"],
    findingClasses: "any",
    summary: "Debate + judge with roles on different models (A.H ≠ A.V) to break shared blind spots.",
    profile: { calls: m(5, 5, 5), avgTokens: 15000, avgMs: 75000, basis: "estimate" },
    exact: true,
    template: linear([
      { kind: "debate", params: { rounds: null, evidenceForced: false } },
      { kind: "judge", params: { label: "adjudicator" } },
    ]),
  },
  {
    key: "e3-self-consistency",
    title: "Self-consistency (stability)",
    badge: "robust",
    decider: "majority",
    roles: ["av", "ah", "judge"],
    findingClasses: "any",
    summary: "Runs NOW M times and takes the majority; the agreement is the stability. An evaluation tool more than a production mode.",
    profile: { calls: m(20, 20, 20), avgTokens: 60000, avgMs: 300000, basis: "estimate" },
    exact: true,
    template: linear([{ kind: "builtin", params: { strategy: "now-blind-neutral", samples: null } }]),
  },
  {
    key: "v1-ledger",
    title: "Evidence ledger (typed exchange)",
    badge: "core",
    decider: "ledger",
    roles: ["av", "ah"],
    findingClasses: "any",
    summary: "Agents cite only controller-issued evidence ids; a deterministic ledger decides (no judge). Not yet benchmarked.",
    profile: { calls: m(2, 8, 8), avgTokens: 24000, avgMs: 120000, basis: "estimate" },
    exact: true,
    template: linear([{ kind: "builtin", params: { strategy: "v1-ledger", samples: 1 } }]),
  },
  {
    key: "sca-validity",
    title: "SCA validity / exploitability / priority",
    badge: "core",
    decider: "self",
    roles: ["classifier"],
    findingClasses: "sca",
    summary: "Dependency findings: scanner validity from manifests and lockfiles, exploitability from usage, deterministic priority.",
    profile: { calls: m(1, 2, 2), avgTokens: 6000, avgMs: 30000, basis: "estimate" },
    exact: true,
    template: linear([{ kind: "builtin", params: { strategy: "sca-validity", samples: 1 } }]),
  },
];

export const BUILTIN_BY_KEY: Readonly<Record<string, BuiltinStrategy>> = Object.fromEntries(BUILTIN_STRATEGIES.map((b) => [b.key, b]));
export const BUILTIN_KEYS: readonly string[] = BUILTIN_STRATEGIES.map((b) => b.key);

/** A deep copy of a built-in's template, ready to edit in the studio. */
export function templateOf(key: string): StrategyGraph | null {
  const b = BUILTIN_BY_KEY[key];
  return b ? (JSON.parse(JSON.stringify(b.template)) as StrategyGraph) : null;
}
