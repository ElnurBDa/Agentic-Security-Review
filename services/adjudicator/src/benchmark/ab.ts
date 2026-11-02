/**
 * Pre-registered evidence experiment (docs/preregistration-owasp-evidence-ab.md):
 *   A = production evidence (±12-line window)   B = whole enclosing method (evaluation-only)
 * Same 40 findings, strategies, model, prompts and pinned corpus. Nothing here calls a model.
 *
 *  · evidenceAudit  — builds each case in one mode; leakage checks + evidence sufficiency + packet size
 *  · plan           — cost estimates per experiment + the combined hard cap
 *  · abReport       — per-experiment metrics + paired A→B outcome transitions (exact McNemar)
 */
import { buildCase } from "../evidence.ts";
import type { AdjudicateDeps } from "../core/runner.ts";
import { CORPUS_ALLOW, OWASP_PROJECT_ID, stripJavaComments, testOf, type CorpusManifest } from "./owasp.ts";
import type { SourceClient } from "../provenance.ts";

export type EvidenceMode = "radius" | "method";
export const METHOD_MAX_LINES = 200;
export const windowingOf = (mode: EvidenceMode) => (mode === "method" ? { mode: "method" as const, maxLines: METHOD_MAX_LINES } : undefined);

/** Text that must never appear in an agent-visible packet. */
const FORBIDDEN: [string, RegExp][] = [
  ["expected-results file name", /expectedresults/i],
  ["expected-results row", /BenchmarkTest\d{5},\w+,(true|false)/i],
  ["label vocabulary", /\b(exploitable_tp|scanner_fp|real vulnerability)\b/i],
  ["benchmark reviewer id", /owasp-benchmark-1\.2-expected/i],
  ["scorecard / results dirs", /\b(scorecard|results)\/[\w-]+\.(csv|xml|html)/i],
];

export interface CaseAudit {
  findingId: string; test?: string; mode: EvidenceMode;
  windows: { file: string; fromLine: number; toLine: number; shape: string; resolvedSha?: string }[];
  textChars: number;
  /** decisive lines = every `bar = …` assignment in the sink file (Benchmark convention: `bar` is the value that reaches the sink) */
  decisiveLines: number[]; decisiveShown: number;
  sufficiency: "full" | "partial" | "none" | "n/a";
  leaks: string[];               // empty = clean
}

/** Build one case in `mode` and check what an agent would see. */
export async function auditCase(findingId: string, mode: EvidenceMode, m: CorpusManifest, src: SourceClient, deps: AdjudicateDeps): Promise<CaseAudit> {
  const c = await buildCase(findingId, { ...deps, windowing: windowingOf(mode) });
  if (!c) throw new Error(`finding ${findingId} not found`);
  const leaks: string[] = [];
  for (const [what, re] of FORBIDDEN) if (re.test(c.text)) leaks.push(`packet contains ${what}`);
  const windows = c.provenance.windows.map((w) => ({ file: w.file, fromLine: w.fromLine, toLine: w.toLine, shape: w.shape ?? "radius", resolvedSha: w.resolvedSha }));
  for (const w of windows) {
    if (!CORPUS_ALLOW.test(w.file)) leaks.push(`window from a non-allowlisted path ${w.file}`);
    if (w.resolvedSha !== m.corpusCommit) leaks.push(`window ${w.file} not at the pinned corpus commit (${w.resolvedSha})`);
    const f = await src.file(OWASP_PROJECT_ID, w.file, m.corpusCommit);
    if (f.status !== "ok") leaks.push(`window file ${w.file} not servable`);
    else if (stripJavaComments(f.content) !== f.content) leaks.push(`served file ${w.file} still contains comments`);
  }
  if (c.provenance.revision.status !== "pinned") leaks.push(`revision not pinned (${c.provenance.revision.status})`);
  // evidence sufficiency (label-blind, pre-registered)
  let decisive: number[] = [];
  if (c.sinkFile) {
    const f = await src.file(OWASP_PROJECT_ID, c.sinkFile, m.corpusCommit);
    if (f.status === "ok") decisive = f.content.split("\n").flatMap((l, i) => (/\bbar\s*=(?!=)/.test(l) ? [i + 1] : []));
  }
  const shown = (ln: number) => windows.some((w) => w.file === c.sinkFile && w.fromLine <= ln && ln <= w.toLine);
  const k = decisive.filter(shown).length;
  return {
    findingId, test: testOf(c.sinkFile), mode, windows, textChars: c.text.length,
    decisiveLines: decisive, decisiveShown: k,
    sufficiency: !decisive.length ? "n/a" : k === decisive.length ? "full" : k ? "partial" : "none",
    leaks,
  };
}

export function summarizeAudit(cases: CaseAudit[]) {
  const by = <K extends string>(f: (c: CaseAudit) => K) => cases.reduce<Record<string, number>>((a, c) => ((a[f(c)] = (a[f(c)] ?? 0) + 1), a), {});
  const chars = cases.map((c) => c.textChars).sort((a, b) => a - b);
  return {
    cases: cases.length,
    leakFree: cases.filter((c) => !c.leaks.length).length,
    leaks: cases.flatMap((c) => c.leaks.map((l) => `${c.findingId}: ${l}`)),
    sufficiency: by((c) => c.sufficiency),
    windowShapes: by((c) => c.windows.map((w) => w.shape.replace(/^method:.*/, "method")).join("+") || "none"),
    packetChars: { min: chars[0] ?? 0, median: chars[Math.floor(chars.length / 2)] ?? 0, max: chars.at(-1) ?? 0, total: chars.reduce((a, b) => a + b, 0) },
  };
}

// ─── cost plan ─────────────────────────────────────────────────────────────────────────────

/** Tokens per experiment: per-cell baseline (measured gpt-oss averages) + the extra packet tokens
 *  of B × calls per cell (every call assumed to carry the packet — an upper bound). Chars→tokens
 *  at 3 chars/token (code; conservative). The cap is a HARD ceiling enforced by the runner. */
export function plan(o: {
  strategies: string[]; findings: number; baselineTokens: Record<string, number>; callsPerCell: Record<string, number>;
  charsA: number; charsB: number; margin?: number; perCellMax: number; concurrency: number;
}) {
  const margin = o.margin ?? 1.5;
  const extraPerCallB = Math.max(0, (o.charsB - o.charsA) / o.findings / 3);
  const rows = o.strategies.map((s) => {
    const a = (o.baselineTokens[s] ?? 0) * o.findings;
    const b = a + extraPerCallB * (o.callsPerCell[s] ?? 1) * o.findings;
    return { strategy: s, cells: o.findings, estA: Math.round(a), estB: Math.round(b), callsPerCell: o.callsPerCell[s] ?? 1 };
  });
  const estA = rows.reduce((x, r) => x + r.estA, 0), estB = rows.reduce((x, r) => x + r.estB, 0);
  // the runner refuses a cell unless spent + (in-flight+1)×perCellMax fits, so the cap must leave room
  // for that reservation or the last cells would be refused even within budget
  const reserve = o.concurrency * o.perCellMax;
  const capA = Math.ceil((estA * margin + reserve) / 1000) * 1000, capB = Math.ceil((estB * margin + reserve) / 1000) * 1000;
  return { rows, estA, estB, estTotal: estA + estB, margin, reservePerBatch: reserve, capA, capB, combinedCap: capA + capB, extraPacketTokensPerCallB: Math.round(extraPerCallB) };
}

// ─── paired A/B report ────────────────────────────────────────────────────────────────────

type Cls = "correct" | "TP→FP" | "TP→inconclusive" | "TP→hardening" | "FP→TP" | "FP→inconclusive" | "FP→hardening" | "failed" | "not-run";
export interface AbCell { findingId: string; strategy: string; outcome: string; error?: string | null; tokens?: number | null; latencyMs?: number | null; llmCalls?: number | null }

export function classifyCell(c: AbCell | undefined, real: boolean): Cls {
  if (!c) return "not-run";
  if (c.error) return "failed";
  if (real) return c.outcome === "supported_tp" ? "correct" : c.outcome === "refuted_fp" ? "TP→FP" : c.outcome === "hardening" ? "TP→hardening" : "TP→inconclusive";
  return c.outcome === "refuted_fp" ? "correct" : c.outcome === "supported_tp" ? "FP→TP" : c.outcome === "hardening" ? "FP→hardening" : "FP→inconclusive";
}

/** Exact two-sided McNemar (binomial on discordant pairs). */
export function mcnemarExact(b: number, c: number): number {
  const n = b + c; if (!n) return 1;
  const k = Math.min(b, c);
  let p = 0, coef = 1;
  for (let i = 0; i <= k; i++) { if (i > 0) coef = (coef * (n - i + 1)) / i; p += coef; }
  return Math.min(1, (2 * p) / 2 ** n);
}

const pct = (k: number, n: number) => `${k}/${n}${n ? ` (${(100 * k / n).toFixed(1)}%)` : ""}`;
const quant = (xs: number[], q: number) => { if (!xs.length) return null; const s = [...xs].sort((a, b) => a - b); return s[Math.min(s.length - 1, Math.floor(q * s.length))]!; };

export function abTables(o: { ids: string[]; labels: Map<string, boolean>; strategies: string[]; cellsA: AbCell[]; cellsB: AbCell[]; auditA: CaseAudit[]; auditB: CaseAudit[] }) {
  const idx = (cs: AbCell[]) => new Map(cs.map((c) => [`${c.strategy}|${c.findingId}`, c]));
  const A = idx(o.cellsA), B = idx(o.cellsB);
  const suffA = new Map(o.auditA.map((a) => [a.findingId, a.sufficiency])), suffB = new Map(o.auditB.map((a) => [a.findingId, a.sufficiency]));
  const per = o.strategies.map((s) => {
    const rows = o.ids.map((id) => {
      const real = o.labels.get(id)!;
      return { id, real, a: classifyCell(A.get(`${s}|${id}`), real), b: classifyCell(B.get(`${s}|${id}`), real), sA: suffA.get(id), sB: suffB.get(id) };
    });
    const tally = (side: "a" | "b") => {
      const cs = o.ids.map((id) => (side === "a" ? A : B).get(`${s}|${id}`)).filter(Boolean) as AbCell[];
      const count = (k: Cls) => rows.filter((r) => r[side] === k).length;
      const ok = cs.filter((c) => !c.error);
      return {
        correct: count("correct"), tpToFp: count("TP→FP"), tpToInc: count("TP→inconclusive"), tpToHard: count("TP→hardening"),
        fpToTp: count("FP→TP"), fpToInc: count("FP→inconclusive"), fpToHard: count("FP→hardening"),
        failed: count("failed"), notRun: count("not-run"),
        real: rows.filter((r) => r.real).length, notReal: rows.filter((r) => !r.real).length,
        tokens: cs.reduce((x, c) => x + (c.tokens ?? 0), 0), calls: cs.reduce((x, c) => x + (c.llmCalls ?? 0), 0),
        p50: quant(ok.map((c) => c.latencyMs ?? 0), 0.5), p95: quant(ok.map((c) => c.latencyMs ?? 0), 0.95),
      };
    };
    const ta = tally("a"), tb = tally("b");
    const both = rows.filter((r) => !["failed", "not-run"].includes(r.a) && !["failed", "not-run"].includes(r.b));
    const onlyA = both.filter((r) => r.a === "correct" && r.b !== "correct").length, onlyB = both.filter((r) => r.b === "correct" && r.a !== "correct").length;
    const trans: Record<string, number> = {};
    for (const r of rows) trans[`${r.a} → ${r.b}`] = (trans[`${r.a} → ${r.b}`] ?? 0) + 1;
    // correctness split by evidence sufficiency (does seeing the decisive lines go with being right?)
    const bySuff = (side: "a" | "b") => {
      const out: Record<string, { correct: number; n: number }> = {};
      for (const r of rows) { const key = (side === "a" ? r.sA : r.sB) ?? "?"; const x = (out[key] ??= { correct: 0, n: 0 }); x.n++; if (r[side] === "correct") x.correct++; }
      return out;
    };
    return { strategy: s, A: ta, B: tb, pairedN: both.length, correctOnlyA: onlyA, correctOnlyB: onlyB, mcnemarP: +mcnemarExact(onlyA, onlyB).toFixed(4), transitions: trans, bySufficiencyA: bySuff("a"), bySufficiencyB: bySuff("b") };
  });
  return per;
}

export function abMarkdown(o: { batchA: string; batchB: string; per: ReturnType<typeof abTables>; auditA: ReturnType<typeof summarizeAudit>; auditB: ReturnType<typeof summarizeAudit>; mock?: boolean; prereg: string }) {
  const L: string[] = [];
  L.push(`# OWASP Benchmark — evidence experiment A (±12 lines) vs B (enclosing method)`, "",
    `Batches: A \`${o.batchA}\`, B \`${o.batchB}\`. Pre-registration: \`${o.prereg}\`.`, "");
  if (o.mock) L.push("> **HARNESS VALIDATION ONLY — LLM_PROVIDER=mock.** Outcomes come from the offline heuristic mock; they validate the pipeline and the report, not the hypothesis.", "");
  L.push("## Evidence (no model involved)", "", "| | A | B |", "|---|---|---|",
    `| leak-free cases | ${o.auditA.leakFree}/${o.auditA.cases} | ${o.auditB.leakFree}/${o.auditB.cases} |`,
    `| sufficiency full / partial / none / n.a. | ${["full", "partial", "none", "n/a"].map((k) => o.auditA.sufficiency[k] ?? 0).join(" / ")} | ${["full", "partial", "none", "n/a"].map((k) => o.auditB.sufficiency[k] ?? 0).join(" / ")} |`,
    `| packet chars median (max) | ${o.auditA.packetChars.median} (${o.auditA.packetChars.max}) | ${o.auditB.packetChars.median} (${o.auditB.packetChars.max}) |`,
    `| window shapes | ${Object.entries(o.auditA.windowShapes).map(([k, v]) => `${k} ${v}`).join(", ")} | ${Object.entries(o.auditB.windowShapes).map(([k, v]) => `${k} ${v}`).join(", ")} |`, "");
  for (const p of o.per) {
    const { A, B } = p;
    L.push(`## ${p.strategy}`, "", "| outcome (k/n) | A | B |", "|---|--:|--:|",
      `| **correct** (real→TP, not-real→FP) | ${pct(A.correct, A.real + A.notReal)} | ${pct(B.correct, B.real + B.notReal)} |`,
      `| **TP→FP** (unsafe closure) | ${pct(A.tpToFp, A.real)} | ${pct(B.tpToFp, B.real)} |`,
      `| TP→inconclusive | ${pct(A.tpToInc, A.real)} | ${pct(B.tpToInc, B.real)} |`,
      `| TP→hardening | ${pct(A.tpToHard, A.real)} | ${pct(B.tpToHard, B.real)} |`,
      `| **FP→TP** (false alarm) | ${pct(A.fpToTp, A.notReal)} | ${pct(B.fpToTp, B.notReal)} |`,
      `| FP→inconclusive | ${pct(A.fpToInc, A.notReal)} | ${pct(B.fpToInc, B.notReal)} |`,
      `| FP→hardening | ${pct(A.fpToHard, A.notReal)} | ${pct(B.fpToHard, B.notReal)} |`,
      `| failures (error/cap/timeout) | ${A.failed} | ${B.failed} |`,
      `| not run (spending cap) | ${A.notRun} | ${B.notRun} |`,
      `| tokens total / LLM calls | ${A.tokens} / ${A.calls} | ${B.tokens} / ${B.calls} |`,
      `| latency p50 / p95 ms | ${A.p50 ?? "–"} / ${A.p95 ?? "–"} | ${B.p50 ?? "–"} / ${B.p95 ?? "–"} |`, "",
      `Paired (both cells completed): n=${p.pairedN}; correct only in A: ${p.correctOnlyA}, only in B: ${p.correctOnlyB}; exact McNemar p=${p.mcnemarP}.`, "",
      "| transition A → B | findings |", "|---|--:|",
      ...Object.entries(p.transitions).sort((a, b) => b[1] - a[1]).map(([k, v]) => `| ${k} | ${v} |`), "",
      `Correct by evidence sufficiency — A: ${Object.entries(p.bySufficiencyA).map(([k, v]) => `${k} ${v.correct}/${v.n}`).join(", ")}; B: ${Object.entries(p.bySufficiencyB).map(([k, v]) => `${k} ${v.correct}/${v.n}`).join(", ")}`, "");
  }
  return L.join("\n");
}
