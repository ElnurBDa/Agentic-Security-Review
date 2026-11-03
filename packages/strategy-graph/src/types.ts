/**
 * A composed strategy is a small directed acyclic graph of agent steps. Execution walks ONE path
 * from `start` to a `verdict`: every node has a single `next` edge except `gate`, which picks `yes`
 * or `no`. Nodes share a run state — the debate exchange (text the judge reads) and the current
 * decision candidate — so the semantics of each step match the hand-written strategies exactly
 * (see services/adjudicator/src/composer and its parity tests).
 */
import type { AgentOutcome, AgentRole, Severity } from "@agentic-security-review/domain";

export const GRAPH_SCHEMA_VERSION = 1 as const;

export const NODE_KINDS = [
  "start",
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
] as const;
export type NodeKind = (typeof NODE_KINDS)[number];

export type Port = "next" | "yes" | "no";

/** Parameters per node kind. `null` (or absent) means "inherit the run configuration". */
export interface NodeParams {
  start: Record<string, never>;
  classify: { role?: "classifier" | "triage"; label?: string };
  /** blind = sees only the case; exchange = sees the exchange so far; revise = sees its own previous
   *  assessment and the latest A.H argument (the NOW "A.V-final" step). */
  assess: {
    stance?: "neutral" | "adversarial";
    context?: "blind" | "exchange" | "revise";
    threshold?: number | null;
    label?: string;
    speaker?: string;
  };
  argue: { context?: "none" | "exchange"; label?: string; speaker?: string };
  debate: { rounds?: number | null; evidenceForced?: boolean; threshold?: number | null };
  judge: { label?: string };
  panel: { k?: number | null };
  converge: { rounds?: number | null; threshold?: number | null };
  builtin: { strategy?: string; samples?: number | null };
  gate: { outcomes?: AgentOutcome[]; minConfidence?: number; blockAtOrAbove?: Severity | null; blockTraceStepsAtLeast?: number | null };
  verdict: Record<string, never>;
}

export interface GraphNode<K extends NodeKind = NodeKind> {
  id: string;
  kind: K;
  params?: NodeParams[K];
  /** Canvas position — presentation only, ignored by validation and execution. */
  position?: { x: number; y: number };
  /** Optional display name shown on the canvas. */
  title?: string;
}

export interface GraphEdge {
  id: string;
  source: string;
  target: string;
  /** Defaults to "next". Only `gate` nodes emit "yes" / "no". */
  sourcePort?: Port;
}

export interface StrategyGraph {
  schemaVersion: typeof GRAPH_SCHEMA_VERSION;
  nodes: GraphNode[];
  edges: GraphEdge[];
}

export type IssueLevel = "error" | "warning";
export interface GraphIssue {
  level: IssueLevel;
  code: string;
  message: string;
  nodeId?: string;
  edgeId?: string;
}

export interface CallRange {
  min: number;
  max: number;
  typical: number;
}

export interface GraphEstimate {
  calls: CallRange;
  tokens: CallRange;
  /** Sequential wall time for one finding (ms). */
  ms: CallRange;
  roles: AgentRole[];
  paths: number;
}

export interface ValidationResult {
  ok: boolean;
  issues: GraphIssue[];
  estimate: GraphEstimate | null;
}
