/**
 * THE canonical Strategy contract — one source of truth imported by models/context/steps/runner,
 * every strategy module, and the experiment runner. No re-declaration anywhere (critique #1).
 *
 * A Strategy is PURE choreography: it only touches `ctx`. It does not call the DB, does not
 * enforce safety, and does not write verdicts. The runner wraps it and is the security boundary.
 */
import type { Citation, Outcome } from "../agents/schema.ts";
import type { CasePacket } from "../evidence.ts";

/** Every distinct agent role a step may play. Drives per-role model routing + governance. */
export type Role = "av" | "av-anti" | "ah" | "judge" | "triage" | "classifier";

/** Stable keys — one per strategy (the deck is authoritative). Used as registry key, CLI token,
 *  strategy_result.strategy value, and transcript filename segment (critique: ONE id set). */
export type StrategyKey =
  | "b0-single" | "b1-av-only" | "b2-ah-only"
  | "d1-debate-av" | "d2-debate-judge" | "now-blind-neutral"
  | "d4-converge" | "d5-evidence-forced"
  | "e1-panel" | "e2-multimodel" | "e3-self-consistency"
  | "c1-tiered"
  | "v1-ledger"
  | "sca-validity";

/** Which provider+model a role resolves to. A custom-registry model also carries its connection
 *  (endpoint + decrypted key) and the per-connection code-egress opt-in, set by the control plane. */
export interface RoleModel {
  provider: "trusted-gateway" | "gemini" | "anthropic" | "openai" | "gateway" | "mock";
  model?: string;
  temperature?: number;
  baseUrl?: string;
  apiKey?: string;
  codeEgress?: boolean;
}

/** Per-experiment knobs. Serializable → one JSON column per run. */
export interface StrategyConfig {
  rounds: number;                                  // debate n; default 2
  panelK: number;                                  // E1 judges (odd); default 3
  samples: number;                                 // E3 M; default 5
  roleModels: Partial<Record<Role, RoleModel>>;    // per-role routing (unset → models.ts default)
  repeat: number;                                  // E3/retry index; ALWAYS set (0 for single run)
  extra: {                                         // typed per-strategy knobs (not opaque)
    citationThreshold?: number;                    // stanceToOutcome confidence gate (default 0.5)
    c1ClearFp?: number;                            // C1 tier-1 FP confidence (default 0.9)
    c1ClearTp?: number;                            // C1 tier-1 TP confidence (default 0.95)
    e3Temperature?: number;                        // E3 sampling temp (default 0.7)
    d5MaxFetches?: number;                         // design rule per-round fetch budget
    c1Tier2?: "debate" | "now" | "v1-ledger";      // C1 tier-2 choreography (default debate)
    c1ClearFloor?: "critical" | "high" | "medium" | "low" | "info"; // C1: tier-1 never clears at/above
    c1TraceEscalate?: number;                      // C1: tier-1 never clears traces with ≥ N steps
    evalEvidence?: "radius" | "method";            // label only: evidence shape of an evaluation batch (read by no strategy)
  };
}

/** Hard caps the runner enforces via the instrumented context. Constant across strategies,
 *  but a strategy may widen them via meta.caps (E3×M, E1×K) — merged over DEFAULT_CAPS. */
export interface Caps {
  maxCalls: number; maxTokens: number; maxMs: number;
  maxRounds: number; maxFetches: number; maxFetchBytes: number;
}

export interface Cost { calls: number; tokens: number; ms: number; fetches: number }

export interface FetchRequest { file: string; line?: number; radius?: number }
export interface FetchResult { file: string; fromLine: number; toLine: number; text: string }
export interface FetchRecord { file: string; fromLine: number; toLine: number; bytes: number }

export interface TranscriptStep {
  seq: number; role: Role; label: string; model: string;
  input: string; output: unknown; tokens: number; ms: number; fetches?: FetchRecord[];
}

export interface RoleCompleteOpts {
  system: string;
  messages: { role: "user" | "assistant"; content: string }[];
  label: string;
  json?: boolean;
  temperature?: number;
  maxTokens?: number;
}

/** Thrown by ctx.llm when a per-finding cap is hit; the runner catches → inconclusive. */
export class CapExceeded extends Error {
  constructor(public cap: string) { super(`cap exceeded: ${cap}`); }
}

/** The one input a strategy receives. It may ONLY use these. */
export interface StrategyContext {
  readonly case: CasePacket;
  readonly config: StrategyConfig;
  readonly caps: Caps;
  /** Governed, metered LLM accessor — the ONLY way to call a model. Resolves role→provider/model
   *  (code roles ⇒ trusted-gateway), counts calls/tokens/ms, enforces caps (throws CapExceeded), appends a
   *  TranscriptStep, and returns the raw completion text. */
  llm(role: Role, opts: RoleCompleteOpts): Promise<string>;
  /** Bounded code-fetch (design rule / evidence-v2). Returns null when budget exhausted (never throws). */
  fetchCode(req: FetchRequest): Promise<FetchResult | null>;
  note(label: string, data: unknown): void;
  readonly cost: Readonly<Cost>;
  readonly transcript: ReadonlyArray<TranscriptStep>;
  /** Code windows delivered so far (sink window + any fetches) — used for citation grounding. */
  readonly deliveredWindows: ReadonlyArray<{ file: string; fromLine: number; toLine: number }>;
}

/** What a strategy returns — RAW, pre-safety. The runner post-processes (grounding, caps, disposition). */
export interface StrategyResult {
  outcome: Outcome;
  confidence: number;
  citations: Citation[];
  reasoning: string;
  signals?: Record<string, unknown>;
}

export interface StrategyMeta {
  key: StrategyKey;
  title: string;
  badge: "base" | "debate" | "robust" | "cost" | "core";
  stance: "neutral" | "adversarial" | "pro" | "either" | "n/a";
  blindFirst: boolean | "optional";
  decider: "self" | "av" | "judge" | "panel" | "consensus" | "majority" | "tier2" | "ledger";
  multiModel: boolean;
  roles: Role[];
  costStars: 1 | 2 | 3 | 4;
  /** Widen the constant caps for fan-out strategies (E3 ×M, E1 ×K). Merged over DEFAULT_CAPS. */
  caps?: Partial<Caps>;
}

export type StrategyRun = (ctx: StrategyContext) => Promise<StrategyResult>;
export interface Strategy { meta: StrategyMeta; run: StrategyRun }
