import type { Strategy } from "../core/types.ts";
import type { EvidenceRequest, HypothesisRebuttal, StopReason, ValidationReport } from "../agents/contract.ts";
import { ahBrief, ahRebut, avValidate } from "../core/steps.ts";
import { decideFromLedger, EvidenceRegistry, refStats, unreadableTurns, type Ledger } from "../core/ledger.ts";

/** Evidence requests honoured per turn / per case (on top of the ctx.fetchCode byte + count caps). */
export const V1_REQUESTS_PER_TURN = 3;
export const V1_REQUESTS_TOTAL = 6;

/**
 * V1 — evidence-exchange contract (ledger). Blind A.V report → A.H structured brief → ≤ rounds of
 * A.V challenges ⇄ A.H rebuttals, with agent-requested code fetched under budget. There is NO
 * judge: the outcome is what the verified evidence allows (core/ledger.ts decideFromLedger); the
 * runner re-checks it. Stops: converged (no blocking challenge left) · stalled (a round added no
 * evidence and the same challenges got the same answers) · max-rounds · evidence-denied ·
 * unreadable (a brief/challenge/rebuttal turn could not be read) · budget (cap → runner).
 */

/** What a round MEANS, ignoring wording: the blocking challenges raised and how A.H answered them. */
export function roundSignature(rep: ValidationReport, reb: HypothesisRebuttal): string {
  const challenges = rep.challenges.filter((c) => c.blocking).map((c) => `${c.type}>${c.targetClaimId ?? ""}`).sort();
  const answers = reb.responses.map((r) => `${r.challengeId}:${r.response}`).sort();
  return `${challenges.join(",")}|${answers.join(",")}`;
}
const v1: Strategy = {
  meta: { key: "v1-ledger", title: "Evidence ledger (typed exchange)", badge: "core", stance: "neutral", blindFirst: true, decider: "ledger", multiModel: false, roles: ["av", "ah"], costStars: 2, caps: { maxCalls: 8 } },
  run: async (ctx) => {
    const reg = new EvidenceRegistry();
    for (const w of ctx.case.windows) reg.addWindow(w);
    for (const n of ctx.case.traceNodes ?? []) reg.addTraceNode(n);
    reg.addScannerMessage(ctx.case.scannerMessage);
    const ledger: Ledger = { registry: reg, reports: [], rebuttals: [], rounds: 0, stopReason: "max-rounds", evidenceDenied: false };
    let requestsUsed = 0;

    /** Fetch requested code into the registry. Returns how many requests were DENIED (budget/missing). */
    async function fulfil(reqs: (EvidenceRequest | undefined)[], label: string): Promise<{ added: number; denied: number }> {
      let added = 0, denied = 0;
      for (const r of reqs.filter((x): x is EvidenceRequest => !!x).slice(0, V1_REQUESTS_PER_TURN)) {
        if (requestsUsed >= V1_REQUESTS_TOTAL) { denied++; continue; }
        requestsUsed++;
        const w = await ctx.fetchCode({ file: r.path, line: r.line, radius: 12 });
        if (!w) { denied++; ctx.note(`evidence-denied:${label}`, r); continue; }
        const before = reg.items.size;
        const id = reg.addWindow(w);
        if (reg.items.size > before) { added++; ctx.note(`evidence-added:${label}`, `${id} = ${w.file}:${w.fromLine}-${w.toLine}`); }
      }
      return { added, denied };
    }
    const blockingNeedsEvidence = (rep: ValidationReport) => rep.challenges.some((c) => c.blocking && c.type === "needs-evidence");

    ledger.blindReport = await avValidate(ctx, { mode: "blind", index: reg.index(), label: "A.V blind" });
    await fulfil(ledger.blindReport.evidenceRequests, "A.V blind");
    ledger.brief = await ahBrief(ctx, { index: reg.index(), label: "A.H brief" });
    await fulfil(ledger.brief.missingEvidence.map((m) => m.request), "A.H brief");

    let stop: StopReason = ledger.brief.unreadable ? "unreadable" : "max-rounds";
    let prevSignature: string | undefined;
    for (let i = 1; i <= ctx.config.rounds && stop !== "unreadable"; i++) {
      ledger.rounds = i;
      const prior = ledger.rebuttals.length ? `\n\nA.H's previous answers: ${JSON.stringify(ledger.rebuttals[ledger.rebuttals.length - 1])}` : "";
      const rep = await avValidate(ctx, { mode: "challenge", index: reg.index(), label: `A.V challenge ${i}`, extra: `A.H's brief: ${JSON.stringify(ledger.brief)}${prior}` });
      ledger.reports.push(rep);
      if (rep.unreadable) { stop = "unreadable"; break; }
      const avFetch = await fulfil(rep.evidenceRequests, `A.V challenge ${i}`);
      if (avFetch.denied && blockingNeedsEvidence(rep)) { ledger.evidenceDenied = true; stop = "evidence-denied"; break; }
      if (!rep.challenges.some((c) => c.blocking)) { stop = "converged"; break; }

      const reb = await ahRebut(ctx, { index: reg.index(), label: `A.H rebuttal ${i}`, extra: `A.H's brief: ${JSON.stringify(ledger.brief)}\n\nA.V's challenges: ${JSON.stringify(rep.challenges)}` });
      ledger.rebuttals.push(reb);
      if (reb.unreadable) { stop = "unreadable"; break; }
      const ahFetch = await fulfil(reb.responses.map((r) => r.request), `A.H rebuttal ${i}`);
      const blocking = rep.challenges.filter((c) => c.blocking);
      if (blocking.every((c) => reb.responses.find((r) => r.challengeId === c.challengeId)?.response === "concede")) { stop = "converged"; break; }
      const signature = roundSignature(rep, reb);
      if (avFetch.added + ahFetch.added === 0 && signature === prevSignature) { stop = "stalled"; break; }
      prevSignature = signature;
    }
    ledger.stopReason = stop;

    const d = decideFromLedger(ledger);
    ctx.note("ledger-decision", { outcome: d.outcome, reasons: d.reasons, stop });
    return {
      outcome: d.outcome,
      confidence: d.outcome === "inconclusive" ? 0.4 : 0.85,
      citations: d.citations,
      reasoning: `[ledger: ${stop}] ${d.reasons.join("; ")}`,
      signals: { ledger, refStats: refStats(ledger), unreadableTurns: unreadableTurns(ledger), stopReason: stop, rounds: ledger.rounds },
    };
  },
};
export default v1;

