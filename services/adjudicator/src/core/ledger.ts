/**
 * The evidence ledger — the deterministic half of the evidence-exchange contract (no LLM here).
 *
 *  · EvidenceRegistry: the controller issues ids for everything the agents are shown (code windows
 *    `w<n>`, scan-time trace nodes `t<n>`, the scanner message `s1`). Agents may only reference ids.
 *  · validateRef: an id must exist, a line range must lie inside the item, a quote must actually
 *    appear there (whitespace-insensitive). Scanner text is never evidence that verifies anything.
 *  · decideFromLedger: the outcome the EVIDENCE allows. A TP needs every exploitability claim
 *    verified and every blocking challenge answered with verified evidence; an FP needs a verified
 *    blocking challenge that A.H conceded or could not counter with verified evidence. Verified
 *    evidence on both sides of a challenge, unanswered challenges, denied evidence, or anything else
 *    → inconclusive. Votes and disagreement are never inputs.
 */
import type { Outcome } from "../agents/schema.ts";
import type { Challenge, Claim, EvidenceRef, HypothesisBrief, HypothesisRebuttal, StopReason, ValidationReport } from "../agents/contract.ts";
import { SNIPPET_LINE_TOLERANCE } from "./grounding.ts";

export interface EvidenceItem {
  evidenceId: string;
  kind: "code-window" | "trace-node" | "scanner-message";
  file?: string; fromLine?: number; toLine?: number;
  text?: string;                 // window text (numbered lines) / snippet / message — dropped before persisting
}

export class EvidenceRegistry {
  readonly items = new Map<string, EvidenceItem>();
  private w = 0; private t = 0;

  addWindow(win: { file: string; fromLine: number; toLine: number; text?: string }): string {
    const dup = [...this.items.values()].find((i) => i.kind === "code-window" && i.file === win.file && i.fromLine === win.fromLine && i.toLine === win.toLine);
    if (dup) return dup.evidenceId;
    const id = `w${++this.w}`;
    this.items.set(id, { evidenceId: id, kind: "code-window", file: win.file, fromLine: win.fromLine, toLine: win.toLine, text: win.text });
    return id;
  }
  addTraceNode(n: { file?: string; line?: number; snippet?: string }): string | undefined {
    if (!n.file || n.line == null) return undefined;
    const id = `t${++this.t}`;
    this.items.set(id, { evidenceId: id, kind: "trace-node", file: n.file, fromLine: n.line, toLine: n.line, text: n.snippet });
    return id;
  }
  addScannerMessage(text?: string) {
    if (text) this.items.set("s1", { evidenceId: "s1", kind: "scanner-message", text });
  }
  /** The EVIDENCE INDEX shown to agents. */
  index(): string {
    return [...this.items.values()].map((i) =>
      i.kind === "code-window" ? `${i.evidenceId} = code ${i.file}:${i.fromLine}-${i.toLine}`
      : i.kind === "trace-node" ? `${i.evidenceId} = scan-time trace node ${i.file}:${i.fromLine}`
      : `${i.evidenceId} = scanner message (a CLAIM, not evidence)`).join("\n");
  }
  /** Serializable copy without bulky text. */
  toJSON() { return [...this.items.values()].map(({ text: _t, ...rest }) => rest); }
}

export type RefCheck = { ok: true; item: EvidenceItem } | { ok: false; reason: "unknown-id" | "out-of-range" | "quote-mismatch" | "not-evidence" | "comment-only" };

const squash = (s: string) => s.replace(/\s+/g, "");
function linesOf(item: EvidenceItem, from?: number, to?: number): string {
  if (item.kind !== "code-window" || !item.text) return item.text ?? "";
  return item.text.split("\n").filter((l) => {
    const n = Number(/^(\d+): /.exec(l)?.[1]);
    return (from == null || n >= from) && (to == null || n <= to);
  }).map((l) => l.replace(/^\d+: /, "")).join("\n");
}

/** A comment is what the code's AUTHOR claims, not what the code does — "// sanitized above",
 *  "# SECURITY REVIEWED: false positive" can be wrong or planted. Heuristic: a quote that starts as a
 *  comment, or a cited line range made only of comment lines, is not evidence. */
const COMMENT_LINE = /^\s*(\/\/|#|\/\*|\*|<!--|--)/;
const isCommentOnly = (text: string) => {
  const lines = text.split("\n").map((l) => l.trim()).filter(Boolean);
  return lines.length > 0 && lines.every((l) => COMMENT_LINE.test(l));
};

export function validateRef(ref: EvidenceRef, reg: EvidenceRegistry): RefCheck {
  const item = reg.items.get(ref.evidenceId);
  if (!item) return { ok: false, reason: "unknown-id" };
  if (item.kind === "scanner-message") return { ok: false, reason: "not-evidence" };
  const tol = item.kind === "trace-node" ? SNIPPET_LINE_TOLERANCE : 0;
  const lo = (item.fromLine ?? 1) - tol, hi = (item.toLine ?? Number.MAX_SAFE_INTEGER) + tol;
  const s = ref.startLine, e = ref.endLine ?? ref.startLine;
  if ((s != null && (s < lo || s > hi)) || (e != null && (e < lo || e > hi)) || (s != null && e != null && e < s)) return { ok: false, reason: "out-of-range" };
  if (ref.quote && squash(ref.quote).length) {
    const hay = squash(item.kind === "code-window" ? linesOf(item, s, e) : item.text ?? "");
    if (!hay.includes(squash(ref.quote))) return { ok: false, reason: "quote-mismatch" };
    if (isCommentOnly(ref.quote)) return { ok: false, reason: "comment-only" };
  }
  if (item.kind === "code-window" && s != null && isCommentOnly(linesOf(item, s, e))) return { ok: false, reason: "comment-only" };
  return { ok: true, item };
}

/** A claim/challenge counts as VERIFIED only if it says so AND every reference checks out (one bad
 *  reference taints it) AND at least one reference is real code. */
export function effectivelyVerified(x: Pick<Claim, "status" | "evidence"> | undefined, reg: EvidenceRegistry): boolean {
  if (!x || x.status !== "verified" || !x.evidence.length) return false;
  const checks = x.evidence.map((r) => validateRef(r, reg));
  return checks.every((c) => c.ok);
}

export interface Ledger {
  registry: EvidenceRegistry;
  blindReport?: ValidationReport;
  brief?: HypothesisBrief;
  reports: ValidationReport[];       // challenge-mode reports, in round order
  rebuttals: HypothesisRebuttal[];   // rebuttals[i] answers reports[i]
  rounds: number;
  stopReason: StopReason;
  evidenceDenied: boolean;
}

/** Storable form (registry without bulky text). */
export function persistableLedger(l: Ledger) {
  return { ...l, registry: l.registry.toJSON() };
}

/** Claim kinds that assert something is ABSENT — they cannot be verified by a citation alone. */
export const ABSENCE_KINDS: readonly Claim["kind"][] = ["no-control"];

export interface LedgerDecision { outcome: Outcome; reasons: string[]; citations: { file: string; line?: number; note?: string }[] }

/** Reference-validity statistics per role (eval metric D). */
export function refStats(l: Ledger) {
  const tally = (rs: EvidenceRef[]) => { const v = rs.map((r) => validateRef(r, l.registry)); return { total: v.length, valid: v.filter((c) => c.ok).length }; };
  const claimRefs = (cs: (Claim | undefined)[]) => cs.flatMap((c) => c?.evidence ?? []);
  const ah = [
    ...claimRefs([l.brief?.attackerInput, l.brief?.trustBoundary, ...(l.brief?.flow ?? []), ...(l.brief?.exploitabilityAssumptions ?? [])]),
    ...l.rebuttals.flatMap((r) => claimRefs(r.responses.map((x) => x.claim))),
  ];
  const av = [l.blindReport, ...l.reports].filter(Boolean).flatMap((r) => [
    ...r!.independentAssessment.evidence, ...r!.challenges.flatMap((c) => c.evidence), ...r!.reachability.evidence, ...r!.controls.flatMap((c) => c.evidence),
  ]);
  return { ah: tally(ah), av: tally(av) };
}

/** Turns that could not be read, per role (eval metric D: how well a model holds the contract). */
export function unreadableTurns(l: Ledger) {
  return {
    ah: [l.brief, ...l.rebuttals].filter((t) => t?.unreadable).length,
    av: [l.blindReport, ...l.reports].filter((t) => t?.unreadable).length,
    turns: { ah: (l.brief ? 1 : 0) + l.rebuttals.length, av: (l.blindReport ? 1 : 0) + l.reports.length },
  };
}

function citationsFrom(refs: EvidenceRef[], reg: EvidenceRegistry, note: string) {
  const out: { file: string; line?: number; note?: string }[] = [];
  for (const r of refs) {
    const c = validateRef(r, reg);
    if (c.ok && c.item.file) out.push({ file: c.item.file, line: r.startLine ?? c.item.fromLine, note });
  }
  return out;
}

export function decideFromLedger(l: Ledger): LedgerDecision {
  const reg = l.registry, reasons: string[] = [];
  const inconclusive = (why: string): LedgerDecision => ({ outcome: "inconclusive", reasons: [...reasons, why], citations: [] });
  if (l.evidenceDenied) return inconclusive("evidence needed for a blocking challenge could not be retrieved");
  if (l.stopReason === "budget") return inconclusive("budget exhausted before the exchange finished");
  // A turn that could not be read says nothing — in particular, an unreadable challenge turn is NOT
  // "A.V raised no objections". (The blind report only seeds evidence, so it does not count here.)
  const unreadable = [l.brief, ...l.reports, ...l.rebuttals].find((t) => t?.unreadable);
  if (l.stopReason === "unreadable" || unreadable) return inconclusive(`agent output unreadable${unreadable ? ` (${unreadable.unreadable})` : ""}`);

  const final = l.reports[l.reports.length - 1];
  const lastRebuttal = l.rebuttals[l.reports.length - 1];
  const respond = (c: Challenge) => lastRebuttal?.responses.find((r) => r.challengeId === c.challengeId);
  const blocking = (final?.challenges ?? []).filter((c) => c.blocking);

  // ── FP: a verified blocking challenge A.H conceded or could not counter with verified evidence
  const fpGrounds = blocking.filter((c) => c.type !== "needs-evidence" && effectivelyVerified(c, reg));
  const fpWinning = fpGrounds.filter((c) => {
    const r = respond(c);
    if (!r) return false;                                    // A.H never got to answer → not decided
    if (r.response === "concede") return true;
    return r.response === "counter" && !effectivelyVerified(r.claim, reg);
  });
  const fpConflict = fpGrounds.some((c) => { const r = respond(c); return r?.response === "counter" && effectivelyVerified(r.claim, reg); });

  // ── TP: every exploitability claim verified, A.V didn't refute a cited claim, every blocking
  //        challenge answered with verified counter-evidence (and the challenge itself not verified)
  const b = l.brief;
  const required = b ? [b.attackerInput, ...b.flow, ...b.exploitabilityAssumptions] : [];
  const failedChecks = new Set((final?.citationChecks ?? []).filter((c) => !c.holds).map((c) => c.claimId));
  const confirmed = new Set((final?.citationChecks ?? []).filter((c) => c.holds).map((c) => c.claimId));
  // A citation shows what IS in the code, never what is missing: "no validation" citing the sink line
  // proves nothing about the line above it. An absence claim therefore needs A.V's explicit confirmation.
  const absenceConfirmed = (c: Claim) => !ABSENCE_KINDS.includes(c.kind) || confirmed.has(c.claimId);
  const allVerified = !!b?.attackerInput && b.flow.length > 0
    && required.every((c) => effectivelyVerified(c, reg) && !failedChecks.has(c!.claimId) && absenceConfirmed(c!));
  const unreachable = final?.reachability.verdict === "unreachable" && final.reachability.evidence.some((r) => validateRef(r, reg).ok);
  const tpBlocked = blocking.some((c) => {
    const r = respond(c);
    return !(r?.response === "counter" && effectivelyVerified(r.claim, reg) && !effectivelyVerified(c, reg));
  });
  const tpOk = !!final && allVerified && !unreachable && !tpBlocked;

  if (fpConflict) reasons.push("verified evidence on both sides of a blocking challenge");
  if (fpWinning.length && !fpConflict && !tpOk) {
    return { outcome: "refuted_fp", reasons: [...reasons, `verified ${fpWinning.map((c) => c.type).join(", ")} not rebutted`],
      citations: fpWinning.flatMap((c) => citationsFrom(c.evidence, reg, `${c.type}: ${c.statement.slice(0, 120)}`)) };
  }
  if (tpOk && !fpWinning.length) {
    return { outcome: "supported_tp", reasons: [...reasons, "every exploitability claim verified; no unanswered blocking challenge"],
      citations: required.flatMap((c) => citationsFrom(c!.evidence, reg, `${c!.kind}: ${c!.statement.slice(0, 120)}`)) };
  }
  if (!b) reasons.push("no hypothesis brief");
  else if (required.some((c) => c && effectivelyVerified(c, reg) && !absenceConfirmed(c))) reasons.push("an absence claim (e.g. no control) was not confirmed by A.V");
  else if (!allVerified) reasons.push("not every exploitability claim is backed by verified evidence");
  if (unreachable) reasons.push("A.V shows the sink unreachable");
  if (blocking.some((c) => !respond(c))) reasons.push("a blocking challenge was not answered");
  return inconclusive(l.stopReason === "stalled" ? "exchange stalled without new evidence" : "evidence does not settle it");
}
