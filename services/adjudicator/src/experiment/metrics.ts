/**
 * Structured metrics for the final report. Emits JSON (not markdown): per-strategy scoring vs human
 * ground truth, the strategy×strategy agreement matrix, and a cross-model comparison restricted to
 * the finding_ids × strategies that ALL compared batches share (apples-to-apples).
 */
import { humanVerdictOutcomes, readBatch } from "@agentic-security-review/ingestion/queries";

export interface StratMetric {
  strategy: string; n: number; tp: number; fp: number; hard: number; inc: number; errs: number;
  knownFp: number; fpOnFp: number; tpOnFp: number; hardOnFp: number; incOnFp: number;
  fpAgreePct: number | null;   // FP✓ / (FP✓ + false-alarm) on the known-FP cohort
  closurePct: number | null;   // FP✓ / knownFp — inconclusives stay in the denominator
  falseAlarmPct: number | null; // false-alarm / knownFp
  incPct: number;              // overall inconclusive share (successful cells only)
  incProdPct: number;          // PRODUCTION view: (inconclusive + failed) / all cells — a failed or
                               // capped cell becomes an inconclusive verdict in production
  avgTokens: number; avgMs: number; avgCalls: number;
}

export function scoreBatch(rows: any[], gt: Map<string, string>) {
  const strategies = [...new Set(rows.map((r) => r.strategy))].sort();
  const byStrat = new Map<string, any[]>();
  for (const r of rows) { const a = byStrat.get(r.strategy) ?? []; a.push(r); byStrat.set(r.strategy, a); }
  const per: StratMetric[] = [];
  for (const s of strategies) {
    const rs = byStrat.get(s)!;
    let tp = 0, fp = 0, hard = 0, inc = 0, errs = 0, knownFp = 0, fpOnFp = 0, tpOnFp = 0, hardOnFp = 0, incOnFp = 0, tok = 0, ms = 0, calls = 0;
    for (const r of rs) {
      // A failed call (API 402/429, cap-exceeded) is NOT a verdict — exclude it from the outcome
      // scoring entirely; it only counts toward coverage (errs). Otherwise failures masquerade as
      // "inconclusive" and corrupt the rates (e.g. a quota-exhausted model looks maximally cautious).
      if (r.error) { errs++; continue; }
      if (r.outcome === "supported_tp") tp++; else if (r.outcome === "refuted_fp") fp++; else if (r.outcome === "hardening") hard++; else inc++;
      tok += r.tokens ?? 0; ms += r.latencyMs ?? 0; calls += r.llmCalls ?? 0;
      if (gt.get(r.findingId) === "refuted_fp") {
        knownFp++;
        // hardening on a known-FP is neither a closure nor a false alarm (it stays open, low priority)
        if (r.outcome === "refuted_fp") fpOnFp++; else if (r.outcome === "supported_tp") tpOnFp++; else if (r.outcome === "hardening") hardOnFp++; else incOnFp++;
      }
    }
    const n = tp + fp + hard + inc, decided = fpOnFp + tpOnFp;  // n = successfully-adjudicated cells
    per.push({
      strategy: s, n, tp, fp, hard, inc, errs, knownFp, fpOnFp, tpOnFp, hardOnFp, incOnFp,
      fpAgreePct: decided ? Math.round((100 * fpOnFp) / decided) : null,
      closurePct: knownFp ? Math.round((100 * fpOnFp) / knownFp) : null,
      falseAlarmPct: knownFp ? Math.round((100 * tpOnFp) / knownFp) : null,
      incPct: n ? Math.round((100 * inc) / n) : 0,
      incProdPct: n + errs ? Math.round((100 * (inc + errs)) / (n + errs)) : 0,
      avgTokens: n ? Math.round(tok / n) : 0, avgMs: n ? Math.round(ms / n) : 0, avgCalls: n ? +(calls / n).toFixed(1) : 0,
    });
  }
  return { strategies, byStrat, per };
}

export async function computeMetrics(batch: string) {
  const rows = (await readBatch(batch)) as any[];
  const findingIds = [...new Set(rows.map((r) => r.findingId as string))];
  const gt = await humanVerdictOutcomes(findingIds);
  const { strategies, byStrat, per } = scoreBatch(rows, gt);

  // agreement matrix
  const outBy = new Map<string, Map<string, string>>();
  for (const s of strategies) { const mm = new Map<string, string>(); for (const r of byStrat.get(s)!) mm.set(r.findingId, r.outcome); outBy.set(s, mm); }
  const agreement: Record<string, Record<string, number | null>> = {};
  for (const a of strategies) {
    agreement[a] = {};
    for (const b of strategies) {
      const ma = outBy.get(a)!, mb = outBy.get(b)!; let shared = 0, agree = 0;
      for (const [fid, oa] of ma) if (mb.has(fid)) { shared++; if (oa === mb.get(fid)) agree++; }
      agreement[a]![b] = shared ? +(agree / shared).toFixed(2) : null;
    }
  }
  const knownFpTotal = [...gt.values()].filter((v) => v === "refuted_fp").length;
  return { batch, findings: findingIds.length, cells: rows.length, strategies, knownFpTotal, perStrategy: per, agreement };
}

/** Cross-model comparison on the shared (finding × strategy) cells across the given batches. */
export async function compareModels(batches: { label: string; model: string }[]) {
  const data = await Promise.all(batches.map(async (b) => ({ ...b, rows: (await readBatch(b.label)) as any[] })));
  // common finding_ids × strategies present in EVERY batch
  const keySets = data.map((d) => new Set(d.rows.map((r) => `${r.findingId}|${r.strategy}`)));
  const common = [...keySets[0]!].filter((k) => keySets.every((s) => s.has(k)));
  const commonFindings = new Set(common.map((k) => k.split("|")[0]));
  const commonStrategies = [...new Set(common.map((k) => k.split("|")[1]!))].sort();
  const gt = await humanVerdictOutcomes([...commonFindings] as string[]);

  const byModel: Record<string, any> = {};
  for (const d of data) {
    const sub = d.rows.filter((r) => common.includes(`${r.findingId}|${r.strategy}`));
    let tp = 0, fp = 0, hard = 0, inc = 0, tok = 0, ms = 0, calls = 0, errs = 0, knownFp = 0, fpOnFp = 0, tpOnFp = 0;
    for (const r of sub) {
      if (r.error) { errs++; continue; } // a failed cell is not a verdict (same rule as scoreBatch)
      if (r.outcome === "supported_tp") tp++; else if (r.outcome === "refuted_fp") fp++; else if (r.outcome === "hardening") hard++; else inc++;
      tok += r.tokens ?? 0; ms += r.latencyMs ?? 0; calls += r.llmCalls ?? 0;
      if (gt.get(r.findingId) === "refuted_fp") { knownFp++; if (r.outcome === "refuted_fp") fpOnFp++; else if (r.outcome === "supported_tp") tpOnFp++; }
    }
    const n = tp + fp + hard + inc; // successfully-adjudicated cells
    byModel[d.model] = {
      label: d.label, n, tp, fp, hard, inc, errs,
      tpPct: n ? Math.round(100 * tp / n) : 0, fpPct: n ? Math.round(100 * fp / n) : 0, incPct: n ? Math.round(100 * inc / n) : 0,
      knownFp, fpAgreePct: (fpOnFp + tpOnFp) ? Math.round(100 * fpOnFp / (fpOnFp + tpOnFp)) : null, falseAlarmPct: knownFp ? Math.round(100 * tpOnFp / knownFp) : null,
      avgTokens: n ? Math.round(tok / n) : 0, avgMs: n ? Math.round(ms / n) : 0, avgCalls: n ? +(calls / n).toFixed(1) : 0,
    };
  }
  // pairwise outcome agreement between models on the shared cells
  const pivot: Record<string, Map<string, string>> = {};
  for (const d of data) { const m = new Map<string, string>(); for (const r of d.rows) if (common.includes(`${r.findingId}|${r.strategy}`)) m.set(`${r.findingId}|${r.strategy}`, r.outcome); pivot[d.model] = m; }
  const models = data.map((d) => d.model);
  const modelAgreement: Record<string, Record<string, number>> = {};
  for (const a of models) { modelAgreement[a] = {}; for (const b of models) {
    const ma = pivot[a]!, mb = pivot[b]!; let sh = 0, ag = 0; for (const [k, oa] of ma) if (mb.has(k)) { sh++; if (oa === mb.get(k)) ag++; } modelAgreement[a]![b] = sh ? +(ag / sh).toFixed(2) : 0;
  } }
  return { commonFindings: commonFindings.size, commonStrategies, cellsPerModel: common.length, byModel, modelAgreement };
}
