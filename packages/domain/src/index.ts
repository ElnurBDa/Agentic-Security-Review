/**
 * Shared domain vocabulary — the single source of truth for enums, labels and orderings that both
 * the control plane and the web app need at RUNTIME (types alone travel via Eden; labels do not).
 *
 * Dependency-free on purpose: it is imported by the browser bundle, by Bun services and by tests.
 * Values mirror the Postgres enums in services/ingestion/src/db/schema.ts — a test pins the match.
 */

// ─── severity ──────────────────────────────────────────────────────────────────
export const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;
export type Severity = (typeof SEVERITIES)[number];

/** 0 = most severe. Unknown severities rank last (fail-safe callers treat them as protected). */
export const severityRank = (s: string | null | undefined): number => {
  const i = SEVERITIES.indexOf(s as Severity);
  return i === -1 ? SEVERITIES.length : i;
};

/** True when `severity` is at or above `floor` (critical ≥ high ≥ …). Unknown → true (protected). */
export function atOrAboveSeverity(severity: string | null | undefined, floor: Severity): boolean {
  const s = SEVERITIES.indexOf(severity as Severity);
  return s === -1 || s <= SEVERITIES.indexOf(floor);
}

export const SEVERITY_LABEL: Record<Severity, string> = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
  info: "Info",
};

// ─── findings / hypotheses ─────────────────────────────────────────────────────
export const FINDING_CLASSES = ["sast", "sca", "secret", "iac", "dast", "container"] as const;
export type FindingClass = (typeof FINDING_CLASSES)[number];
export const FINDING_CLASS_LABEL: Record<FindingClass, string> = {
  sast: "SAST",
  sca: "SCA",
  secret: "Secret",
  iac: "IaC",
  dast: "DAST",
  container: "Container",
};

export const REVIEW_STATUSES = ["unreviewed", "ai_assessed", "decided"] as const;
export type ReviewStatus = (typeof REVIEW_STATUSES)[number];
export const REVIEW_STATUS_LABEL: Record<ReviewStatus, string> = {
  unreviewed: "Not yet processed",
  ai_assessed: "AI-assessed · needs human",
  decided: "Decided",
};

// ─── verdict outcomes ──────────────────────────────────────────────────────────
export const OUTCOMES = ["supported_tp", "hardening", "refuted_fp", "inconclusive", "pending"] as const;
export type Outcome = (typeof OUTCOMES)[number];
/** Outcomes an agent strategy can commit to (pending is a human-hold marker, not a result). */
export const AGENT_OUTCOMES = ["supported_tp", "hardening", "refuted_fp", "inconclusive"] as const;
export type AgentOutcome = (typeof AGENT_OUTCOMES)[number];

export const OUTCOME_LABEL: Record<Outcome, string> = {
  supported_tp: "True positive",
  hardening: "Hardening",
  refuted_fp: "False positive",
  inconclusive: "Inconclusive",
  pending: "Held for human",
};
/** The analyst-facing long form (matches services/ingestion/src/workspace.ts OUTCOME_LABEL). */
export const OUTCOME_DESCRIPTION: Record<Outcome, string> = {
  supported_tp: "Valid vulnerability — exploitable and actionable",
  hardening: "Valid weakness — not exploitable as deployed",
  refuted_fp: "False positive — not worth acting on",
  inconclusive: "Needs investigation — decisive evidence missing",
  pending: "Held for human review",
};
export const OUTCOME_SHORT: Record<Outcome, string> = {
  supported_tp: "TP",
  hardening: "HRD",
  refuted_fp: "FP",
  inconclusive: "INC",
  pending: "HOLD",
};

export const RESOLUTIONS = ["remediate", "accepted_risk", "deferred", "wont_fix"] as const;
export type Resolution = (typeof RESOLUTIONS)[number];
export const RESOLUTION_LABEL: Record<Resolution, string> = {
  remediate: "Remediate",
  accepted_risk: "Accepted risk",
  deferred: "Deferred",
  wont_fix: "Won't fix",
};

// ─── agents ────────────────────────────────────────────────────────────────────
export const AGENT_ROLES = ["classifier", "triage", "av", "av-anti", "ah", "judge"] as const;
export type AgentRole = (typeof AGENT_ROLES)[number];
export const AGENT_ROLE_META: Record<AgentRole, { label: string; short: string; description: string }> = {
  classifier: { label: "Classifier", short: "CLS", description: "Single pass: reads the finding and the code and labels it directly." },
  triage: { label: "Triage", short: "TRI", description: "Fast first pass that clears only the obvious cases." },
  av: { label: "Validation agent", short: "A.V", description: "Neutral validator — decides for itself, looking in both directions." },
  "av-anti": {
    label: "Validation agent (defence)",
    short: "A.V⁻",
    description: "Adversarial validator — argues the finding is NOT exploitable.",
  },
  ah: {
    label: "Hypothesis agent",
    short: "A.H",
    description: "Prosecution — argues, as far as the evidence allows, that it IS exploitable.",
  },
  judge: { label: "Judge", short: "JDG", description: "Neutral adjudicator — weighs the exchange and the code, not who argued longer." },
};

// ─── strategies ────────────────────────────────────────────────────────────────
export const STRATEGY_BADGES = ["base", "debate", "robust", "cost", "core", "custom"] as const;
export type StrategyBadge = (typeof STRATEGY_BADGES)[number];

/** Lifecycle of a composed (custom) strategy — the benchmark gate (design rule). */
export const STRATEGY_STATUSES = ["draft", "benchmarking", "production", "archived"] as const;
export type StrategyStatus = (typeof STRATEGY_STATUSES)[number];
export const STRATEGY_STATUS_LABEL: Record<StrategyStatus, string> = {
  draft: "Draft · experiment-only",
  benchmarking: "Benchmarking",
  production: "Production",
  archived: "Archived",
};

/** Prefix of every composed strategy key; built-in keys never carry it (no shadowing). */
export const GRAPH_STRATEGY_PREFIX = "graph:";
export const isGraphStrategyKey = (k: string) => k.startsWith(GRAPH_STRATEGY_PREFIX);

// ─── models ────────────────────────────────────────────────────────────────────
export const PROVIDERS = ["trusted-gateway", "gemini", "openai", "anthropic", "gateway", "mock"] as const;
export type Provider = (typeof PROVIDERS)[number];
export interface ModelInfo {
  id: string;
  provider: Provider;
  label: string;
  note: string;
  codeAllowed: boolean;
}
/** Models the harness knows. Availability is decided by the server (keys + governance + paid gate). */
export const KNOWN_MODELS: readonly ModelInfo[] = [
  { id: "gpt-oss-120b", provider: "trusted-gateway", label: "gpt-oss-120b", note: "Configured gateway model", codeAllowed: true },
  { id: "qwen3-14b", provider: "trusted-gateway", label: "qwen3-14b", note: "Configured gateway model", codeAllowed: true },
  {
    id: "gemini-3.1-pro-preview",
    provider: "gemini",
    label: "gemini-3.1-pro",
    note: "Google · code egress needs ALLOW_GEMINI_CODE",
    codeAllowed: false,
  },
  {
    id: "claude-sonnet-5-5",
    provider: "anthropic",
    label: "Claude Sonnet 5.5",
    note: "Anthropic · needs ANTHROPIC_API_KEY; code egress needs ALLOW_ANTHROPIC_CODE",
    codeAllowed: false,
  },
  { id: "mock", provider: "mock", label: "Offline mock", note: "Deterministic, free — for demos and tests", codeAllowed: true },
];

// ─── jobs & runs ───────────────────────────────────────────────────────────────
export const JOB_STATUSES = ["queued", "running", "succeeded", "failed", "cancelled", "interrupted"] as const;
export type JobStatus = (typeof JOB_STATUSES)[number];
export const ACTIVE_JOB_STATUSES: readonly JobStatus[] = ["queued", "running"];

export const RUN_STATUSES = ["queued", "running", "completed", "cancelled", "failed"] as const;
export type RunStatus = (typeof RUN_STATUSES)[number];
/** production → verdict table; experiment → strategy_result only; benchmark → experiment on the labelled set. */
export const RUN_MODES = ["production", "experiment", "benchmark"] as const;
export type RunMode = (typeof RUN_MODES)[number];
export const RUN_MODE_LABEL: Record<RunMode, string> = {
  production: "Production — writes verdicts",
  experiment: "Experiment — strategy_result only",
  benchmark: "Benchmark — labelled FP set",
};

// ─── connectors ────────────────────────────────────────────────────────────────
/** pull = we call the tool's API; push = the tool (CI) posts artifacts to us; agentic = a hypothesis generator (Phase 2). */
export const CONNECTOR_MODES = ["pull", "push", "agentic", "source"] as const;
export type ConnectorMode = (typeof CONNECTOR_MODES)[number];
export const CONNECTOR_STATUSES = ["healthy", "degraded", "failing", "never_synced", "disabled"] as const;
export type ConnectorStatus = (typeof CONNECTOR_STATUSES)[number];
export const SYNC_STATUSES = ["queued", "running", "succeeded", "failed"] as const;
export type SyncStatus = (typeof SYNC_STATUSES)[number];

// ─── disposition ───────────────────────────────────────────────────────────────
/** What a policy rule asks for. The server's hard rails may downgrade it (never upgrade). */
export const DISPOSITION_ACTIONS = ["auto_close", "require_approval", "shadow", "hardening_backlog", "human_review"] as const;
export type DispositionAction = (typeof DISPOSITION_ACTIONS)[number];
export const DISPOSITION_ACTION_LABEL: Record<DispositionAction, string> = {
  auto_close: "Write to source automatically",
  require_approval: "Write to source after human approval",
  shadow: "Shadow — log what would happen",
  hardening_backlog: "Hardening backlog",
  human_review: "Human review",
};
export const DISPOSITION_STATES = [
  "shadowed",
  "awaiting_approval",
  "approved",
  "rejected",
  "executed",
  "refused",
  "failed",
  "queued_review",
] as const;
export type DispositionState = (typeof DISPOSITION_STATES)[number];
export const DISPOSITION_MODES = ["shadow", "live"] as const;
export type DispositionMode = (typeof DISPOSITION_MODES)[number];

// ─── access ────────────────────────────────────────────────────────────────────
/** viewer ⊂ analyst ⊂ admin; ingest (CI push) is separate. */
export const USER_ROLES = ["viewer", "analyst", "admin", "ingest"] as const;
export type UserRole = (typeof USER_ROLES)[number];

// ─── live events (SSE) ─────────────────────────────────────────────────────────
/** Topics the control plane streams; the web app maps each to the query keys it invalidates. */
export const EVENT_TOPICS = ["job", "run", "verdict", "finding", "connector", "sync", "disposition", "strategy", "setting"] as const;
export type EventTopic = (typeof EVENT_TOPICS)[number];
export interface LiveEvent {
  topic: EventTopic;
  id: string;
  /** Present when the event concerns one repository — used to scope delivery per principal. */
  repositoryId?: string | null;
  status?: string | null;
  runId?: string | null;
  at: string;
}
