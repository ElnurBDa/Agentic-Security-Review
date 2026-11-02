/**
 * Composable step functions reused across all 12 strategies. Every step calls the model ONLY via
 * ctx.llm (metered + capped) and wraps parsing in safeParse so a single malformed turn degrades
 * to unresolved/inconclusive instead of aborting a debate or panel (critique).
 */
import type { StrategyContext, StrategyResult } from "./types.ts";
import type { AhCase, Adjudication, AvAssessment, Citation, Outcome, Stance } from "../agents/schema.ts";
import { OUTCOMES, safeParse, stanceToOutcome } from "../agents/schema.ts";
import * as P from "../agents/prompts.ts";
import { normBrief, normRebuttal, normReport, type HypothesisBrief, type HypothesisRebuttal, type ValidationReport } from "../agents/contract.ts";

const num = (x: unknown, d = 0.5) => (typeof x === "number" && x >= 0 && x <= 1 ? x : d);

/** Normalize a model's citations to {file, line?, note?}. Models sometimes emit "path:line [note]"
 *  strings instead of objects (A.H did, before its prompt specified the shape); those are parsed so
 *  they can be grounded. Anything else (free-text quotes, objects without a file) is dropped —
 *  grounding would reject it anyway. A numeric-string line is coerced. */
export function normalizeCitations(raw: unknown): { citations: Citation[]; repaired: number } {
  if (!Array.isArray(raw)) return { citations: [], repaired: 0 };
  const out: Citation[] = [];
  let repaired = 0;
  for (const c of raw) {
    if (typeof c === "string") {
      const m = /^\s*(.+?):(\d+)(?:-\d+)?(?:\s+(.*))?$/.exec(c);
      if (m && /[\\/.]/.test(m[1]!)) { out.push({ file: m[1]!.trim(), line: Number(m[2]), note: m[3]?.trim() || undefined }); repaired++; }
    } else if (c && typeof c === "object" && typeof (c as any).file === "string") {
      const line = Number((c as any).line);
      out.push({ file: (c as any).file, line: Number.isFinite(line) && line > 0 ? line : undefined, note: (c as any).note });
    }
  }
  return { citations: out, repaired };
}

/** Citations from a parsed turn; a repaired (string-form) citation is noted for the transcript. */
function cites(ctx: StrategyContext, x: any, label: string): Citation[] {
  const r = normalizeCitations(x?.citations);
  if (r.repaired) ctx.note(`citation-repaired:${label}`, r.repaired);
  return r.citations;
}
const user = (content: string) => [{ role: "user" as const, content }];
const e3temp = (ctx: StrategyContext) => ctx.config.extra.e3Temperature;

export async function avAssess(ctx: StrategyContext, o: { adversarial?: boolean; label: string; extra?: string }): Promise<AvAssessment> {
  const raw = await ctx.llm(o.adversarial ? "av-anti" : "av", {
    system: o.adversarial ? P.P_AV_ANTI : P.P_AV, label: o.label,
    messages: user(ctx.case.text + (o.extra ? `\n\n${o.extra}` : "")), temperature: e3temp(ctx),
  });
  const p = safeParse<AvAssessment>(raw);
  if (!p.ok) { ctx.note(`parse-fail:${o.label}`, p.error); return { stance: "unresolved", confidence: 0.3, citations: [], reasoning: `(unparseable: ${p.error})` }; }
  const st = p.value.stance;
  return { stance: (["supported", "contradicted", "hardening", "unresolved"].includes(st) ? st : "unresolved") as Stance, confidence: num(p.value.confidence), citations: cites(ctx, p.value, o.label), reasoning: p.value.reasoning ?? "" };
}

export async function ahArgue(ctx: StrategyContext, o: { label: string; extra?: string }): Promise<AhCase> {
  const raw = await ctx.llm("ah", { system: P.P_AH, label: o.label, messages: user(ctx.case.text + (o.extra ? `\n\n${o.extra}` : "")), temperature: e3temp(ctx) });
  const p = safeParse<AhCase>(raw);
  if (!p.ok) { ctx.note(`parse-fail:${o.label}`, p.error); return { argument: `(unparseable: ${p.error})`, citations: [], confidence: 0.3 }; }
  return { argument: p.value.argument ?? "", citations: cites(ctx, p.value, o.label), confidence: num(p.value.confidence) };
}

function parseVerdict(ctx: StrategyContext, raw: string, label: string): Adjudication {
  const p = safeParse<Adjudication>(raw);
  if (!p.ok) { ctx.note(`parse-fail:${label}`, p.error); return { outcome: "inconclusive", confidence: 0.3, citations: [], reasoning: `(unparseable: ${p.error})` }; }
  const oc = p.value.outcome;
  return { outcome: (OUTCOMES.includes(oc) ? oc : "inconclusive") as Outcome, confidence: num(p.value.confidence), citations: cites(ctx, p.value, label), reasoning: p.value.reasoning ?? "" };
}

export async function adjudicate(ctx: StrategyContext, o: { label: string; exchange: string }): Promise<Adjudication> {
  const raw = await ctx.llm("judge", { system: P.P_JUDGE, label: o.label, messages: user(`${ctx.case.text}\n\nEXCHANGE:\n${o.exchange}`), temperature: e3temp(ctx) });
  return parseVerdict(ctx, raw, o.label);
}

export async function classifyDirect(ctx: StrategyContext, o: { role: "classifier" | "triage"; label: string }): Promise<Adjudication> {
  const raw = await ctx.llm(o.role, { system: o.role === "triage" ? P.P_TRIAGE : P.P_CLASSIFIER, label: o.label, messages: user(ctx.case.text), temperature: e3temp(ctx) });
  return parseVerdict(ctx, raw, o.label);
}

/** n rounds of A.H (pro) ⇄ A.V-ANTI (defence). evidenceForced fetches a fresh window each round. */
export async function debateRounds(ctx: StrategyContext, o: { n: number; evidenceForced?: boolean }): Promise<{ rounds: { ah: AhCase; av: AvAssessment }[]; exchange: string }> {
  const rounds: { ah: AhCase; av: AvAssessment }[] = [];
  const parts: string[] = [];
  // design rule: cycle a DIFFERENT target file per round (sink + dataflow-node files), within a budget.
  const targets = [...new Set([ctx.case.sinkFile, ...ctx.case.windows.map((w) => w.file)].filter(Boolean) as string[])];
  const fetchBudget = ctx.config.extra.d5MaxFetches ?? ctx.caps.maxFetches;
  for (let i = 1; i <= o.n; i++) {
    let extra = parts.length ? `Prior exchange:\n${parts.join("\n")}` : "";
    if (o.evidenceForced && targets.length && ctx.cost.fetches < fetchBudget) {
      const tgt = targets[(i - 1) % targets.length]!;
      const line = tgt === ctx.case.sinkFile ? ctx.case.sinkLine : undefined;
      const w = await ctx.fetchCode({ file: tgt, line, radius: 10 });
      if (w) { extra += `\n\nNEWLY FETCHED CODE ${w.file}:${w.fromLine}-${w.toLine}:\n${w.text}`; ctx.note(`fetch:round${i}`, `${w.file}:${w.fromLine}-${w.toLine}`); }
    }
    const ah = await ahArgue(ctx, { label: `A.H round ${i}/${o.n}`, extra });
    parts.push(`A.H (round ${i}): ${ah.argument}`);
    const av = await avAssess(ctx, { adversarial: true, label: `A.V-anti round ${i}/${o.n}`, extra: `${extra}\nA.H (round ${i}): ${ah.argument}` });
    parts.push(`A.V (round ${i}): [${av.stance}] ${av.reasoning}`);
    rounds.push({ ah, av });
  }
  return { rounds, exchange: parts.join("\n") };
}

/** K independent judges vote on the exchange; majority outcome + split. */
export async function panelVote(ctx: StrategyContext, o: { k: number; exchange: string }): Promise<{ verdicts: Adjudication[]; outcome: Outcome; split: Record<string, number>; confidence: number }> {
  const verdicts: Adjudication[] = [];
  for (let j = 1; j <= o.k; j++) verdicts.push(await adjudicate(ctx, { label: `judge ${j}/${o.k}`, exchange: o.exchange }));
  const m = majority(verdicts.map((v) => v.outcome));
  // confidence = the panel's agreement fraction (robust to ties, unlike winners-only averaging)
  return { verdicts, outcome: m.outcome, split: m.split, confidence: num(m.agreement) };
}

export function majority(outcomes: Outcome[]): { outcome: Outcome; split: Record<string, number>; agreement: number } {
  const split: Record<string, number> = {};
  for (const o of outcomes) split[o] = (split[o] ?? 0) + 1;
  // tie-break conservatively toward inconclusive
  let best: Outcome = "inconclusive", bestN = -1;
  for (const o of OUTCOMES) {
    const n = split[o] ?? 0;
    if (n > bestN) { best = o; bestN = n; }
  }
  const total = outcomes.length || 1;
  const topTies = Object.values(split).filter((n) => n === bestN).length;
  if (topTies > 1) best = "inconclusive";
  return { outcome: best, split, agreement: bestN / total };
}

export const asResult = (a: { outcome: Outcome; confidence: number; citations: Citation[]; reasoning: string }, signals?: Record<string, unknown>): StrategyResult =>
  ({ outcome: a.outcome, confidence: a.confidence, citations: a.citations, reasoning: a.reasoning, signals });

export { stanceToOutcome };

// ─── evidence-exchange contract v1 steps ───────────────────────────────────────
// Each returns a NORMALIZED contract object; a malformed turn degrades to an empty (non-verifying)
// structure, which the ledger check treats as "nothing proven" → never a fabricated verdict. An empty
// structure also says nothing (no challenges, no answers), so the turn is marked `unreadable` and the
// ledger strategy stops instead of reading silence as agreement.

const contractUser = (ctx: StrategyContext, index: string, extra?: string) =>
  user(`${ctx.case.text}\n\nEVIDENCE INDEX (cite only these ids):\n${index}${extra ? `\n\n${extra}` : ""}`);

/** Why a contract turn cannot be read: not JSON, or JSON without the list the turn exists to produce. */
function unreadableReason(ctx: StrategyContext, label: string, p: { ok: true; value: unknown } | { ok: false; error: string }, requiredList?: string): string | undefined {
  const why = !p.ok ? `not JSON: ${p.error}`
    : requiredList && !Array.isArray((p.value as any)?.[requiredList]) ? `no "${requiredList}" array`
    : !p.value || typeof p.value !== "object" ? "not a JSON object" : undefined;
  if (why) ctx.note(`parse-fail:${label}`, why);
  return why;
}

export async function avValidate(ctx: StrategyContext, o: { mode: "blind" | "challenge"; index: string; label: string; extra?: string }): Promise<ValidationReport> {
  const raw = await ctx.llm("av", { system: o.mode === "blind" ? P.P_AV_BLIND : P.P_AV_CHALLENGE, label: o.label, messages: contractUser(ctx, o.index, o.extra) });
  const p = safeParse<unknown>(raw);
  const unreadable = unreadableReason(ctx, o.label, p, o.mode === "challenge" ? "challenges" : undefined);
  const r = normReport(p.ok ? p.value : {});
  return unreadable ? { ...r, unreadable } : r;
}

export async function ahBrief(ctx: StrategyContext, o: { index: string; label: string; extra?: string }): Promise<HypothesisBrief> {
  const raw = await ctx.llm("ah", { system: P.P_AH_BRIEF, label: o.label, messages: contractUser(ctx, o.index, o.extra) });
  const p = safeParse<unknown>(raw);
  const unreadable = unreadableReason(ctx, o.label, p);
  const b = normBrief(p.ok ? p.value : {});
  return unreadable ? { ...b, unreadable } : b;
}

export async function ahRebut(ctx: StrategyContext, o: { index: string; label: string; extra: string }): Promise<HypothesisRebuttal> {
  const raw = await ctx.llm("ah", { system: P.P_AH_REBUT, label: o.label, messages: contractUser(ctx, o.index, o.extra) });
  const p = safeParse<unknown>(raw);
  const unreadable = unreadableReason(ctx, o.label, p, "responses");
  const r = normRebuttal(p.ok ? p.value : {});
  return unreadable ? { ...r, unreadable } : r;
}
