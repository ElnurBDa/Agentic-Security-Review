/**
 * The node palette. Each kind declares its ports, its parameters (as descriptors the web inspector
 * renders generically) and how to derive the agent roles and model calls it costs. Adding a node
 * kind = one entry here + one executor in services/adjudicator/src/composer/nodes.ts.
 */
import { AGENT_OUTCOMES, type AgentRole, SEVERITIES } from "@agentic-security-review/domain";
import { BUILTIN_BY_KEY } from "./builtins.ts";
import type { CallRange, GraphNode, NodeKind, Port } from "./types.ts";

export type ParamType = "int" | "number" | "enum" | "bool" | "text" | "outcomes" | "severity" | "strategy";

export interface ParamDescriptor {
  key: string;
  label: string;
  type: ParamType;
  help?: string;
  min?: number;
  max?: number;
  step?: number;
  options?: readonly { value: string; label: string }[];
  /** Shown when the value is null/absent; `inherit: true` means "taken from the run configuration". */
  defaultValue?: unknown;
  inherit?: boolean;
}

export type NodeCategory = "flow" | "agent" | "ensemble" | "control";

export interface NodeKindDescriptor {
  kind: NodeKind;
  label: string;
  description: string;
  category: NodeCategory;
  /** Output ports this kind must connect (empty = terminal). */
  ports: readonly Port[];
  params: readonly ParamDescriptor[];
  /** Whether the node sets the decision candidate a `verdict` returns. */
  decides: boolean;
  /** Whether the node adds to the exchange a `judge`/`panel` reads. */
  speaks: boolean;
  /** Whether the node needs a non-empty exchange to be meaningful. */
  readsExchange: boolean;
  roles(node: GraphNode): AgentRole[];
  calls(node: GraphNode, defaults: RunDefaults): CallRange;
}

/** Run-level defaults a node inherits when its parameter is null (mirror makeDefaultConfig). */
export interface RunDefaults {
  rounds: number;
  panelK: number;
  samples: number;
}
export const DEFAULT_RUN_DEFAULTS: RunDefaults = { rounds: 2, panelK: 3, samples: 5 };

const fixed = (n: number): CallRange => ({ min: n, max: n, typical: n });
const p = <T>(node: GraphNode, key: string): T | undefined => (node.params as Record<string, T> | undefined)?.[key] ?? undefined;
const num = (node: GraphNode, key: string, fallback: number) => {
  const v = p<number | null>(node, key);
  return typeof v === "number" && Number.isFinite(v) ? v : fallback;
};

const THRESHOLD: ParamDescriptor = {
  key: "threshold",
  label: "Decision threshold",
  type: "number",
  min: 0,
  max: 1,
  step: 0.05,
  defaultValue: 0.5,
  inherit: true,
  help: "Minimum confidence for the agent's stance to become TP/FP; below it the result is inconclusive.",
};
const ROUNDS: ParamDescriptor = {
  key: "rounds",
  label: "Rounds",
  type: "int",
  min: 1,
  max: 6,
  defaultValue: 2,
  inherit: true,
  help: "A.H ⇄ A.V exchanges.",
};

export const NODE_KINDS_CATALOG: Record<NodeKind, NodeKindDescriptor> = {
  start: {
    kind: "start",
    label: "Hypothesis",
    description: "Entry: the finding, its trace and the code windows.",
    category: "flow",
    ports: ["next"],
    params: [],
    decides: false,
    speaks: false,
    readsExchange: false,
    roles: () => [],
    calls: () => fixed(0),
  },
  classify: {
    kind: "classify",
    label: "Classify",
    description: "One agent labels the finding directly (B0 / C1 tier-1).",
    category: "agent",
    ports: ["next"],
    decides: true,
    speaks: false,
    readsExchange: false,
    params: [
      {
        key: "role",
        label: "Role",
        type: "enum",
        defaultValue: "classifier",
        options: [
          { value: "classifier", label: "Classifier" },
          { value: "triage", label: "Triage (obvious cases only)" },
        ],
      },
      { key: "label", label: "Step label", type: "text", defaultValue: "classify" },
    ],
    roles: (n) => [p<AgentRole>(n, "role") === "triage" ? "triage" : "classifier"],
    calls: () => fixed(1),
  },
  assess: {
    kind: "assess",
    label: "Validate (A.V)",
    description: "The validation agent takes a stance: supported, contradicted, hardening or unresolved.",
    category: "agent",
    ports: ["next"],
    decides: true,
    speaks: true,
    readsExchange: false,
    params: [
      {
        key: "stance",
        label: "Stance",
        type: "enum",
        defaultValue: "neutral",
        options: [
          { value: "neutral", label: "Neutral" },
          { value: "adversarial", label: "Adversarial (defence)" },
        ],
      },
      {
        key: "context",
        label: "Sees",
        type: "enum",
        defaultValue: "blind",
        options: [
          { value: "blind", label: "Only the case (blind)" },
          { value: "exchange", label: "The exchange so far" },
          { value: "revise", label: "Its earlier view + A.H's argument" },
        ],
      },
      THRESHOLD,
      { key: "label", label: "Step label", type: "text", defaultValue: "A.V" },
      { key: "speaker", label: "Name in the exchange", type: "text", defaultValue: "A.V" },
    ],
    roles: (n) => [p<string>(n, "stance") === "adversarial" ? "av-anti" : "av"],
    calls: () => fixed(1),
  },
  argue: {
    kind: "argue",
    label: "Argue (A.H)",
    description: "The hypothesis agent argues the finding is exploitable.",
    category: "agent",
    ports: ["next"],
    decides: false,
    speaks: true,
    readsExchange: false,
    params: [
      {
        key: "context",
        label: "Sees",
        type: "enum",
        defaultValue: "none",
        options: [
          { value: "none", label: "Only the case" },
          { value: "exchange", label: "The exchange so far" },
        ],
      },
      { key: "label", label: "Step label", type: "text", defaultValue: "A.H" },
      { key: "speaker", label: "Name in the exchange", type: "text", defaultValue: "A.H" },
    ],
    roles: () => ["ah"],
    calls: () => fixed(1),
  },
  debate: {
    kind: "debate",
    label: "Debate",
    description: "n rounds of A.H (prosecution) ⇄ A.V-anti (defence). Decides from the final A.V stance.",
    category: "agent",
    ports: ["next"],
    decides: true,
    speaks: true,
    readsExchange: false,
    params: [
      ROUNDS,
      {
        key: "evidenceForced",
        label: "Evidence-forced",
        type: "bool",
        defaultValue: false,
        help: "Fetch a fresh code window every round (design rule), within the fetch budget.",
      },
      THRESHOLD,
    ],
    roles: () => ["ah", "av-anti"],
    calls: (n, d) => fixed(2 * num(n, "rounds", d.rounds)),
  },
  judge: {
    kind: "judge",
    label: "Judge",
    description: "A neutral adjudicator rules on the exchange and the code.",
    category: "agent",
    ports: ["next"],
    decides: true,
    speaks: false,
    readsExchange: true,
    params: [{ key: "label", label: "Step label", type: "text", defaultValue: "adjudicator" }],
    roles: () => ["judge"],
    calls: () => fixed(1),
  },
  panel: {
    kind: "panel",
    label: "Judge panel",
    description: "K independent judges vote; the majority wins and agreement is the confidence.",
    category: "ensemble",
    ports: ["next"],
    decides: true,
    speaks: false,
    readsExchange: true,
    params: [
      {
        key: "k",
        label: "Judges (K)",
        type: "int",
        min: 1,
        max: 9,
        defaultValue: 3,
        inherit: true,
        help: "Odd K avoids ties (ties resolve to inconclusive).",
      },
    ],
    roles: () => ["judge"],
    calls: (n, d) => fixed(num(n, "k", d.panelK)),
  },
  converge: {
    kind: "converge",
    label: "Converge",
    description: "Each round A.H argues, then an adversarial and a neutral A.V vote; stop when they agree, else inconclusive (design rule).",
    category: "ensemble",
    ports: ["next"],
    decides: true,
    speaks: true,
    readsExchange: false,
    params: [ROUNDS, THRESHOLD],
    roles: () => ["ah", "av-anti", "av"],
    calls: (n, d) => {
      const r = num(n, "rounds", d.rounds);
      return { min: 3, max: 3 * r, typical: Math.min(3 * r, 4.7) };
    },
  },
  builtin: {
    kind: "builtin",
    label: "Built-in strategy",
    description: "Runs a whole built-in strategy as one step; with samples > 1 it is a self-consistency majority (E3).",
    category: "ensemble",
    ports: ["next"],
    decides: true,
    speaks: false,
    readsExchange: false,
    params: [
      { key: "strategy", label: "Strategy", type: "strategy", defaultValue: "now-blind-neutral" },
      {
        key: "samples",
        label: "Samples (M)",
        type: "int",
        min: 1,
        max: 15,
        defaultValue: 1,
        inherit: true,
        help: "1 = run once. >1 = majority over M runs at the E3 temperature. Inherit = the run's samples setting.",
      },
    ],
    roles: (n) => [...(BUILTIN_BY_KEY[p<string>(n, "strategy") ?? ""]?.roles ?? [])],
    calls: (n, d) => {
      const b = BUILTIN_BY_KEY[p<string>(n, "strategy") ?? ""];
      // null = inherit the run's samples (the E3 template); absent = run once
      const raw = (n.params as { samples?: number | null } | undefined)?.samples;
      const m = Math.max(1, raw === null ? d.samples : typeof raw === "number" ? raw : 1);
      if (!b) return fixed(0);
      return { min: b.profile.calls.min * m, max: b.profile.calls.max * m, typical: b.profile.calls.typical * m };
    },
  },
  gate: {
    kind: "gate",
    label: "Gate",
    description: "Branch on the current decision: yes when its outcome is in the set with enough confidence (and no block applies).",
    category: "control",
    ports: ["yes", "no"],
    decides: false,
    speaks: false,
    readsExchange: false,
    params: [
      {
        key: "outcomes",
        label: "Outcome is one of",
        type: "outcomes",
        defaultValue: ["refuted_fp"],
        options: AGENT_OUTCOMES.map((o) => ({ value: o, label: o })),
      },
      { key: "minConfidence", label: "Confidence ≥", type: "number", min: 0, max: 1, step: 0.05, defaultValue: 0.9 },
      {
        key: "blockAtOrAbove",
        label: "Never pass at/above severity",
        type: "severity",
        defaultValue: null,
        options: SEVERITIES.map((s) => ({ value: s, label: s })),
        help: "Protects severe findings from a cheap shortcut.",
      },
      { key: "blockTraceStepsAtLeast", label: "Never pass with a trace of ≥ N steps", type: "int", min: 1, max: 50, defaultValue: null },
    ],
    roles: () => [],
    calls: () => fixed(0),
  },
  verdict: {
    kind: "verdict",
    label: "Verdict",
    description: "Terminal: returns the current decision. The SafetyRunner still grounds it.",
    category: "flow",
    ports: [],
    params: [],
    decides: false,
    speaks: false,
    readsExchange: false,
    roles: () => [],
    calls: () => fixed(0),
  },
};

export const PALETTE: readonly NodeKind[] = [
  "classify",
  "assess",
  "argue",
  "debate",
  "judge",
  "panel",
  "converge",
  "builtin",
  "gate",
  "verdict",
];
