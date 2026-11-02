/**
 * Evidence-exchange contract v1 — the typed messages A.H and A.V exchange in ledger strategies.
 *
 * Agents never mint citations: they reference controller-issued `evidenceId`s (an EVIDENCE INDEX
 * is shown to them), optionally narrowed to a line range and a short verbatim quote. Every claim is
 * labelled verified / asserted / assumption, and the controller — not the model — re-checks each
 * reference (core/ledger.ts). Model output is normalized defensively here: unknown enum values,
 * missing arrays and oversized lists are coerced to safe, bounded shapes.
 */

export type Epistemic = "verified" | "asserted" | "assumption";

/** A pointer into the controller's evidence registry. */
export interface EvidenceRef { evidenceId: string; startLine?: number; endLine?: number; quote?: string }

export type ClaimKind = "attacker-input" | "flow-step" | "trust-boundary" | "sink-danger" | "no-control" | "reachability" | "other";
export interface Claim { claimId: string; kind: ClaimKind; statement: string; status: Epistemic; evidence: EvidenceRef[] }

export interface EvidenceRequest { path: string; line?: number; reason: string }

/** A.H — the hypothesis brief (round 1). */
export interface HypothesisBrief {
  mechanism: string;
  attackerInput?: Claim;
  flow: Claim[];
  trustBoundary?: Claim;
  exploitabilityAssumptions: Claim[];
  missingEvidence: { what: string; request?: EvidenceRequest }[];
  confidence: number;
  unreadable?: string;           // set by the controller, never the model: why this turn could not be read
}

/** A.H — answers to specific challenges (later rounds). */
export interface HypothesisRebuttal {
  responses: { challengeId: string; response: "concede" | "counter" | "need-evidence"; claim?: Claim; request?: EvidenceRequest }[];
  unreadable?: string;
}

export type ChallengeType = "rejects-assumption" | "control-present" | "unreachable" | "citation-wrong" | "needs-evidence";
export interface Challenge {
  challengeId: string; targetClaimId?: string; type: ChallengeType; blocking: boolean;
  statement: string; evidence: EvidenceRef[]; status: Epistemic;
}

/** A.V — independent assessment (blind) or validation of a brief (challenge mode). */
export interface ValidationReport {
  independentAssessment: { summary: string; evidence: EvidenceRef[] };
  citationChecks: { claimId: string; holds: boolean; note: string }[];
  challenges: Challenge[];
  controls: { kind: string; evidence: EvidenceRef[]; effective: "yes" | "no" | "unknown" }[];
  reachability: { verdict: "reachable" | "unreachable" | "unknown"; evidence: EvidenceRef[] };
  rejectedAssumptions: string[];
  evidenceRequests: EvidenceRequest[];
  unresolvedQuestions: string[];
  recommendation: { outcome: "supported_tp" | "refuted_fp" | "inconclusive"; justification: string };
  unreadable?: string;
}

/** `unreadable`: a brief, challenge or rebuttal turn could not be read. An empty challenge list must never
 *  pass for "A.V has no objections", so the exchange stops there and the ledger allows only inconclusive. */
export type StopReason = "converged" | "stalled" | "budget" | "max-rounds" | "evidence-denied" | "unreadable";

// ─── defensive normalization of model JSON ────────────────────────────────────

const LIMIT = { claims: 12, refs: 6, challenges: 8, requests: 3, text: 600, quote: 200 } as const;
const str = (x: unknown, max: number = LIMIT.text) => (typeof x === "string" ? x.slice(0, max) : x == null ? "" : String(x).slice(0, max));
const oneOf = <T extends string>(x: unknown, allowed: readonly T[], d: T): T => (allowed.includes(x as T) ? (x as T) : d);
const arr = (x: unknown, max: number): unknown[] => (Array.isArray(x) ? x.slice(0, max) : []);
const posInt = (x: unknown) => { const n = Number(x); return Number.isInteger(n) && n > 0 ? n : undefined; };
const conf = (x: unknown) => (typeof x === "number" && x >= 0 && x <= 1 ? x : 0.5);

export function normRef(x: any): EvidenceRef | null {
  const id = typeof x === "string" ? x : x?.evidenceId ?? x?.id;
  if (typeof id !== "string" || !id.trim()) return null;
  return { evidenceId: id.trim(), startLine: posInt(x?.startLine), endLine: posInt(x?.endLine), quote: x?.quote ? str(x.quote, LIMIT.quote) : undefined };
}
const refs = (x: unknown) => arr(x, LIMIT.refs).map(normRef).filter((r): r is EvidenceRef => !!r);

const CLAIM_KINDS: readonly ClaimKind[] = ["attacker-input", "flow-step", "trust-boundary", "sink-danger", "no-control", "reachability", "other"];
export function normClaim(x: any, fallbackId: string): Claim | undefined {
  if (!x || typeof x !== "object") return undefined;
  return {
    claimId: str(x.claimId || fallbackId, 40), kind: oneOf(x.kind, CLAIM_KINDS, "other"),
    statement: str(x.statement), status: oneOf(x.status, ["verified", "asserted", "assumption"] as const, "asserted"),
    evidence: refs(x.evidence),
  };
}
const normRequest = (x: any): EvidenceRequest | undefined =>
  x && typeof x.path === "string" && x.path.trim() ? { path: str(x.path, 300), line: posInt(x.line), reason: str(x.reason, 200) } : undefined;

export function normBrief(x: any): HypothesisBrief {
  return {
    mechanism: str(x?.mechanism),
    attackerInput: normClaim(x?.attackerInput, "input"),
    flow: arr(x?.flow, LIMIT.claims).map((c, i) => normClaim(c, `flow${i + 1}`)).filter((c): c is Claim => !!c),
    trustBoundary: normClaim(x?.trustBoundary, "boundary"),
    exploitabilityAssumptions: arr(x?.exploitabilityAssumptions, LIMIT.claims).map((c, i) => normClaim(c, `assume${i + 1}`)).filter((c): c is Claim => !!c),
    missingEvidence: arr(x?.missingEvidence, LIMIT.requests).map((m: any) => ({ what: str(m?.what), request: normRequest(m?.request) })),
    confidence: conf(x?.confidence),
  };
}

export function normRebuttal(x: any): HypothesisRebuttal {
  return {
    responses: arr(x?.responses, LIMIT.challenges).map((r: any, i) => ({
      challengeId: str(r?.challengeId, 40),
      response: oneOf(r?.response, ["concede", "counter", "need-evidence"] as const, "need-evidence"),
      claim: normClaim(r?.claim, `counter${i + 1}`),
      request: normRequest(r?.request),
    })).filter((r) => r.challengeId),
  };
}

const CH_TYPES: readonly ChallengeType[] = ["rejects-assumption", "control-present", "unreachable", "citation-wrong", "needs-evidence"];
export function normReport(x: any): ValidationReport {
  return {
    independentAssessment: { summary: str(x?.independentAssessment?.summary), evidence: refs(x?.independentAssessment?.evidence) },
    citationChecks: arr(x?.citationChecks, LIMIT.claims).map((c: any) => ({ claimId: str(c?.claimId, 40), holds: c?.holds === true, note: str(c?.note, 300) })).filter((c) => c.claimId),
    challenges: arr(x?.challenges, LIMIT.challenges).map((c: any, i) => ({
      challengeId: str(c?.challengeId || `ch${i + 1}`, 40), targetClaimId: c?.targetClaimId ? str(c.targetClaimId, 40) : undefined,
      type: oneOf(c?.type, CH_TYPES, "needs-evidence"), blocking: c?.blocking !== false,
      statement: str(c?.statement), evidence: refs(c?.evidence),
      status: oneOf(c?.status, ["verified", "asserted", "assumption"] as const, "asserted"),
    })),
    controls: arr(x?.controls, LIMIT.claims).map((c: any) => ({ kind: str(c?.kind, 40), evidence: refs(c?.evidence), effective: oneOf(c?.effective, ["yes", "no", "unknown"] as const, "unknown") })),
    reachability: { verdict: oneOf(x?.reachability?.verdict, ["reachable", "unreachable", "unknown"] as const, "unknown"), evidence: refs(x?.reachability?.evidence) },
    rejectedAssumptions: arr(x?.rejectedAssumptions, LIMIT.claims).map((s) => str(s, 40)),
    evidenceRequests: arr(x?.evidenceRequests, LIMIT.requests).map(normRequest).filter((r): r is EvidenceRequest => !!r),
    unresolvedQuestions: arr(x?.unresolvedQuestions, 6).map((s) => str(s, 300)),
    recommendation: {
      outcome: oneOf(x?.recommendation?.outcome, ["supported_tp", "refuted_fp", "inconclusive"] as const, "inconclusive"),
      justification: str(x?.recommendation?.justification),
    },
  };
}
