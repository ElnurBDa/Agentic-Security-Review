/**
 * Report over a batch in strategy_result: per-strategy metrics (committed-FP agreement,
 * false-alarm rate, inconclusive rate, cost) + a strategy×strategy agreement matrix + CSV.
 * Honest about the ground-truth limitation: all human labels are FP, so there is no TP-recall.
 */
import { humanVerdictOutcomes, readBatch } from "@agentic-security-review/ingestion/queries";

interface M { n: number; tp: number; fp: number; hard: number; inc: number; knownFp: number; fpOnFp: number; tpOnFp: number; incOnFp: number; tokens: number; ms: number; calls: number; errs: number }

export async function reportBatch(batchLabel: string): Promise<{ markdown: string; csv: string }> {
  const rows = (await readBatch(batchLabel)) as any[];
  if (!rows.length) return { markdown: `No results for batch "${batchLabel}".`, csv: "" };
  const findingIds = [...new Set(rows.map((r) => r.findingId as string))];
  const gt = await humanVerdictOutcomes(findingIds);
  const strategies = [...new Set(rows.map((r) => r.strategy))].sort();

  const byStrat = new Map<string, typeof rows>();
  for (const r of rows) { const a = byStrat.get(r.strategy) ?? []; a.push(r); byStrat.set(r.strategy, a); }

  const metrics = new Map<string, M>();
  for (const s of strategies) {
    const m: M = { n: 0, tp: 0, fp: 0, hard: 0, inc: 0, knownFp: 0, fpOnFp: 0, tpOnFp: 0, incOnFp: 0, tokens: 0, ms: 0, calls: 0, errs: 0 };
    for (const r of byStrat.get(s)!) {
      if (r.error) { m.errs++; continue; } // a failed cell is not a verdict — coverage only (same rule as metrics.ts)
      m.n++; m.tokens += r.tokens ?? 0; m.ms += r.latencyMs ?? 0; m.calls += r.llmCalls ?? 0;
      if (r.outcome === "supported_tp") m.tp++; else if (r.outcome === "refuted_fp") m.fp++; else if (r.outcome === "hardening") m.hard++; else m.inc++;
      if (gt.get(r.findingId) === "refuted_fp") {
        m.knownFp++;
        if (r.outcome === "refuted_fp") m.fpOnFp++; else if (r.outcome === "supported_tp") m.tpOnFp++; else if (r.outcome !== "hardening") m.incOnFp++;
      }
    }
    metrics.set(s, m);
  }

  const pct = (a: number, b: number) => (b ? `${Math.round((100 * a) / b)}%` : "—");
  const knownFpTotal = [...gt.values()].filter((v) => v === "refuted_fp").length;

  let md = `# Experiment "${batchLabel}"\n\n`;
  md += `${findingIds.length} findings · ${strategies.length} strategies · ${rows.length} cells. `;
  md += `Ground truth: ${knownFpTotal} human-labelled **FP** ("Not an Issue"; suppressed/waived accepted-risk excluded); no "Exploitable" labels → **no TP-recall measurable**. Failed cells (API error / cap) are excluded from scoring and counted in **err**.\n\n`;
  md += `## Per-strategy\n\nOn the **known-FP cohort** the three dispositions (FP✓ / TP✗-alarm / Inc) sum to knownFP.\n\n`;
  md += `| strategy | n | out TP/FP/H/Inc | knownFP | FP✓ | TP✗ alarm | Inc | FP-agree¹ | avg tok | avg ms | calls | err |\n`;
  md += `|---|--:|:--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|\n`;
  for (const s of strategies) {
    const m = metrics.get(s)!;
    const decided = m.fpOnFp + m.tpOnFp;
    md += `| ${s} | ${m.n} | ${m.tp}/${m.fp}/${m.hard}/${m.inc} | ${m.knownFp} | ${pct(m.fpOnFp, m.knownFp)} | ${pct(m.tpOnFp, m.knownFp)} | ${pct(m.incOnFp, m.knownFp)} | ${pct(m.fpOnFp, decided)} | ${m.n ? Math.round(m.tokens / m.n) : 0} | ${m.n ? Math.round(m.ms / m.n) : 0} | ${m.n ? (m.calls / m.n).toFixed(1) : 0} | ${m.errs} |\n`;
  }
  md += `\n**FP✓ / TP✗ / Inc** are shares of the known-FP cohort (FP✓ = correctly called FP; TP✗ = false alarm, the worst error; Inc = declined). `;
  md += `¹ **FP-agree** = FP✓ / (FP✓ + TP✗) — correctness among the known-FPs it *committed* on.\n`;

  md += `\n## Agreement matrix — fraction of shared findings with identical outcome\n\n`;
  const outBy = new Map<string, Map<string, string>>();
  for (const s of strategies) { const mm = new Map<string, string>(); for (const r of byStrat.get(s)!) mm.set(r.findingId, r.outcome); outBy.set(s, mm); }
  md += `| | ${strategies.join(" | ")} |\n|---|${"---|".repeat(strategies.length)}\n`;
  for (const a of strategies) {
    const cells = strategies.map((b) => {
      const ma = outBy.get(a)!, mb = outBy.get(b)!;
      let shared = 0, agree = 0;
      for (const [fid, oa] of ma) if (mb.has(fid)) { shared++; if (oa === mb.get(fid)) agree++; }
      return shared ? (agree / shared).toFixed(2) : "—";
    });
    md += `| ${a} | ${cells.join(" | ")} |\n`;
  }

  let csv = "strategy,finding,outcome,confidence,tokens,ms,calls,ground_truth\n";
  for (const r of rows) csv += `${r.strategy},${r.findingId},${r.outcome},${r.confidence ?? ""},${r.tokens ?? ""},${r.latencyMs ?? ""},${r.llmCalls ?? ""},${gt.get(r.findingId) ?? ""}\n`;
  return { markdown: md, csv };
}
