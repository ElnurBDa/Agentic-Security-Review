/** Structured outputs exchanged by the agents (fixed fields, not free text — design rule #2). */

export interface Citation { file: string; line?: number; note?: string }

export type Stance = "supported" | "contradicted" | "hardening" | "unresolved";

/** A.V's assessment (initial, blind; and final, after seeing A.H). Neutral framing (rule #3). */
export interface AvAssessment {
  stance: Stance;
  confidence: number;
  citations: Citation[];
  reasoning: string;
  needMoreCode?: boolean;
}

/** A.H argues the case for the hypothesis. */
export interface AhCase {
  argument: string;
  citations: Citation[];
  confidence: number;
}

/** hardening = a REAL weakness in this code that is not realistically exploitable as deployed
 *  (e.g. container runs as root): a backlog item — neither an urgent TP nor a false positive. */
export type Outcome = "supported_tp" | "refuted_fp" | "hardening" | "inconclusive";
export const OUTCOMES: readonly Outcome[] = ["supported_tp", "refuted_fp", "hardening", "inconclusive"];
/** Outcomes that assert something about the code — each needs grounded evidence. */
export const isCommitted = (o: string) => o === "supported_tp" || o === "refuted_fp" || o === "hardening";

/** The adjudicator's final decision. */
export interface Adjudication {
  outcome: Outcome;
  confidence: number;
  citations: Citation[];
  reasoning: string;
}

/** Tolerant JSON extraction: strips <think> reasoning (qwen3 etc.) and code fences. */
export function parseJson<T>(text: string): T {
  const noThink = text.replace(/<think>[\s\S]*?<\/think>/gi, "").replace(/<think>[\s\S]*/i, "");
  const fenced = /```(?:json)?\s*([\s\S]*?)```/.exec(noThink)?.[1];
  const candidate = fenced ?? noThink;
  const start = candidate.indexOf("{");
  const end = candidate.lastIndexOf("}");
  if (start === -1 || end === -1) throw new Error(`no JSON object in LLM output: ${text.slice(0, 200)}`);
  return JSON.parse(candidate.slice(start, end + 1)) as T;
}

/** Non-throwing variant — a malformed turn must not abort a whole debate/panel (critique). */
export function safeParse<T>(text: string): { ok: true; value: T } | { ok: false; error: string } {
  try { return { ok: true, value: parseJson<T>(text) }; }
  catch (e) { return { ok: false, error: e instanceof Error ? e.message : String(e) }; }
}

/** Map a neutral A.V stance + confidence to a verdict outcome (critique: exact spec). */
export function stanceToOutcome(stance: Stance, confidence: number, threshold = 0.5): Outcome {
  if (confidence < threshold) return "inconclusive";
  if (stance === "supported") return "supported_tp";
  if (stance === "contradicted") return "refuted_fp";
  if (stance === "hardening") return "hardening";
  return "inconclusive";
}
