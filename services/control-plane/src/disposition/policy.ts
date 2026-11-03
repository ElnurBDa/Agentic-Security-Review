/**
 * Disposition policy evaluation (design rule) — pure. An admin's ordered rules say what SHOULD happen to an
 * AI verdict (write to the source of record automatically, after approval, shadow-log it, send it
 * to a human or the hardening backlog). The RAILS below then apply; they are code, not data, and
 * can only make an action more conservative — never less. The executor applies mode / kill switch.
 */
import {
  atOrAboveSeverity, type AgentOutcome, type DispositionAction, type FindingClass, type Severity,
} from "@agentic-security-review/domain";

export type Source = "fortify-ssc" | "sonatype-iq" | "oss" | "unknown";

export interface PolicyRule {
  id: string;
  label?: string;
  when: {
    outcomes?: AgentOutcome[];
    minConfidence?: number;
    severities?: Severity[];
    classes?: FindingClass[];
    sources?: Source[];
    strategies?: string[];
  };
  action: DispositionAction;
}

export interface PolicySpec { rules: PolicyRule[]; floor: Severity; minConfidence: number }

export interface VerdictFacts {
  outcome: string;
  confidence: number;
  severity: string;
  findingClass: string;
  source: Source;
  strategy: string | null;
  citations: number;
  escalateHuman: boolean;
}

export interface Rail { rail: string; detail: string }
export interface Evaluation { ruleId: string | null; requested: DispositionAction; effective: DispositionAction; rails: Rail[] }

const RANK: Record<DispositionAction, number> = { auto_close: 0, require_approval: 1, shadow: 2, hardening_backlog: 3, human_review: 3 };

/** The rails, documented for the UI (rendered as locked rows). */
export const RAILS: { id: string; title: string; detail: string }[] = [
  { id: "escalated", title: "Critical true positive → human", detail: "A critical TP is always held for a human PoC; nothing is written to the source." },
  { id: "tp-not-closed", title: "True positives are never closed", detail: "Only a false positive can be written to the source of record; a TP goes to a human to confirm and fix." },
  { id: "hardening-backlog", title: "Hardening → backlog", detail: "A real weakness that is not exploitable as deployed is never closed at source." },
  { id: "inconclusive-human", title: "Inconclusive → human", detail: "Decisive evidence was missing — a person decides." },
  { id: "ungrounded", title: "No citation → human", detail: "A verdict without a grounded code citation cannot drive a write." },
  { id: "critical-floor", title: "Never auto-close critical", detail: "A critical finding is never closed automatically, whatever the floor." },
  { id: "floor", title: "No auto-close at/above the floor", detail: "False positives at or above the policy floor need human approval (default floor: medium)." },
  { id: "min-confidence", title: "Confidence below minimum → approval", detail: "An FP under the policy's minimum confidence needs human approval." },
  { id: "source", title: "Unknown source → human", detail: "Without a source of record (SSC / IQ / OSS ledger) there is nothing to write to." },
];

export function ruleMatches(r: PolicyRule, f: VerdictFacts): boolean {
  const w = r.when;
  if (w.outcomes?.length && !w.outcomes.includes(f.outcome as AgentOutcome)) return false;
  if (w.minConfidence !== undefined && f.confidence < w.minConfidence) return false;
  if (w.severities?.length && !w.severities.includes(f.severity as Severity)) return false;
  if (w.classes?.length && !w.classes.includes(f.findingClass as FindingClass)) return false;
  if (w.sources?.length && !w.sources.includes(f.source)) return false;
  if (w.strategies?.length && !(f.strategy && w.strategies.includes(f.strategy))) return false;
  return true;
}

/** First matching rule → requested action; then every rail that applies, most conservative wins. */
export function evaluatePolicy(p: PolicySpec, f: VerdictFacts): Evaluation {
  const rule = p.rules.find((r) => ruleMatches(r, f));
  const requested: DispositionAction = rule?.action ?? (f.outcome === "hardening" ? "hardening_backlog" : f.outcome === "refuted_fp" ? "require_approval" : "human_review");
  let effective = requested;
  const rails: Rail[] = [];
  // move to a more conservative action (hardening_backlog is a destination of its own: forced)
  const cap = (to: DispositionAction, rail: string, detail: string) => {
    const applies = to === "hardening_backlog" ? effective !== to : RANK[to] > RANK[effective];
    if (applies) { rails.push({ rail, detail }); effective = to; }
  };
  if (f.escalateHuman) cap("human_review", "escalated", "critical true positive — held for a human PoC");
  if (f.outcome === "supported_tp" && RANK[effective] < RANK.shadow) cap("human_review", "tp-not-closed", "a true positive is never written to the source automatically");
  if (f.outcome === "hardening") cap("hardening_backlog", "hardening-backlog", "valid weakness, not exploitable as deployed");
  if (f.outcome === "inconclusive" || f.outcome === "pending") cap("human_review", "inconclusive-human", "no decisive evidence");
  if (f.outcome === "refuted_fp" && f.citations === 0) cap("human_review", "ungrounded", "no grounded citation");
  if (f.outcome === "refuted_fp" && effective === "auto_close") {
    if (f.severity === "critical") cap("require_approval", "critical-floor", "critical findings are never auto-closed");
    else if (atOrAboveSeverity(f.severity, p.floor)) cap("require_approval", "floor", `${f.severity} is at or above the floor (${p.floor})`);
    else if (f.confidence < p.minConfidence) cap("require_approval", "min-confidence", `confidence ${f.confidence.toFixed(2)} < ${p.minConfidence}`);
  }
  if ((effective === "auto_close" || effective === "require_approval") && f.source === "unknown") cap("human_review", "source", "no source of record to write to");
  return { ruleId: rule?.id ?? null, requested, effective, rails };
}

/** First-rollout default: every action runs in SHADOW until an admin goes live; cheap FPs on
 *  low/info may auto-close (in shadow: logged), everything else needs a human. */
export const DEFAULT_POLICY: PolicySpec & { name: string; description: string } = {
  name: "First rollout (shadow)",
  description: "Shadow mode: nothing is written to SSC / IQ until an admin switches the policy to live and releases the kill switch.",
  floor: "medium",
  minConfidence: 0.7,
  rules: [
    { id: "fp-low", label: "Confident FP on low / info → close at source", when: { outcomes: ["refuted_fp"], severities: ["low", "info"], minConfidence: 0.85 }, action: "auto_close" },
    { id: "fp-other", label: "Other false positives → close after approval", when: { outcomes: ["refuted_fp"] }, action: "require_approval" },
    { id: "tp", label: "True positives → human confirm & fix", when: { outcomes: ["supported_tp"] }, action: "human_review" },
    { id: "hardening", label: "Hardening → backlog", when: { outcomes: ["hardening"] }, action: "hardening_backlog" },
    { id: "inconclusive", label: "Inconclusive → human", when: { outcomes: ["inconclusive"] }, action: "human_review" },
  ],
};
