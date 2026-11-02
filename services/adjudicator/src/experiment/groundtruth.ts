/**
 * Ground-truth evaluation (assessment §8). Pure functions — the CLI wires them to the DB.
 *
 *  · splitOf: a FROZEN tune/holdout split by (repository, category) GROUP, so near-duplicates never
 *    straddle it. Deterministic (hash), so adding findings never moves existing ones.
 *  · consensus / cohenKappa: two blind reviewers per finding, an adjudicator on disagreement.
 *  · computeEval: metrics A–E with explicit denominators. A failed/capped cell counts as
 *    inconclusive (that is what production would do). Routing uses the REAL disposition rules.
 */
import { createHash } from "node:crypto";
import { planDisposition, type Severity } from "../disposition/dispatch.ts";
import { isCommitted } from "../agents/schema.ts";

export const GT_LABELS = ["exploitable_tp", "valid_not_exploitable", "context_fp", "scanner_fp", "cannot_determine"] as const;
export type GtLabel = (typeof GT_LABELS)[number];
export type Split = "tune" | "holdout";

/** Share of GROUPS (not findings) assigned to the tune split. */
export const TUNE_SHARE = 0.3;
const SPLIT_SALT = "agentic-sast-gt-v1"; // changing this re-splits everything — don't.

export const groupKeyOf = (f: { repositoryId: string; category?: string | null }) => `${f.repositoryId}|${(f.category ?? "").toLowerCase()}`;

export function splitOf(groupKey: string, tuneShare = TUNE_SHARE): Split {
  const h = createHash("sha256").update(`${SPLIT_SALT}|${groupKey}`).digest();
  return h.readUInt32BE(0) / 0xffffffff < tuneShare ? "tune" : "holdout";
}

// ─── reviewer agreement ───────────────────────────────────────────────────────

export interface ReviewerLabel { findingId: string; reviewer: string; role: "primary" | "secondary" | "adjudicator"; label: GtLabel }
export type Consensus = { label: GtLabel; status: "agreed" | "adjudicated" | "single" } | { label: null; status: "disputed" | "unlabelled" };

/** Two independent reviewers agree → that label; they disagree → the adjudicator's label, else
 *  disputed (excluded from scoring). A single review is kept but flagged ("single"). */
export function consensus(labels: ReviewerLabel[]): Consensus {
  const adj = labels.find((l) => l.role === "adjudicator");
  const reviewers = labels.filter((l) => l.role !== "adjudicator");
  if (!reviewers.length && !adj) return { label: null, status: "unlabelled" };
  if (reviewers.length >= 2) {
    const [a, b] = reviewers;
    if (a!.label === b!.label) return { label: a!.label, status: "agreed" };
    return adj ? { label: adj.label, status: "adjudicated" } : { label: null, status: "disputed" };
  }
  if (adj) return { label: adj.label, status: "adjudicated" };
  return { label: reviewers[0]!.label, status: "single" };
}

/** Cohen's κ over findings labelled by both primary and secondary reviewers. */
export function cohenKappa(pairs: [GtLabel, GtLabel][]): number | null {
  const n = pairs.length;
  if (!n) return null;
  const agree = pairs.filter(([a, b]) => a === b).length / n;
  let expected = 0;
  for (const l of GT_LABELS) {
    const pa = pairs.filter(([a]) => a === l).length / n, pb = pairs.filter(([, b]) => b === l).length / n;
    expected += pa * pb;
  }
  return expected === 1 ? 1 : (agree - expected) / (1 - expected);
}

/** Wilson 95 % score interval for k successes in n. */
export function wilson(k: number, n: number, z = 1.96): [number, number] | null {
  if (!n) return null;
  const p = k / n, d = 1 + (z * z) / n;
  const c = (p + (z * z) / (2 * n)) / d, m = (z * Math.sqrt((p * (1 - p)) / n + (z * z) / (4 * n * n))) / d;
  return [Math.max(0, c - m), Math.min(1, c + m)];
}

// ─── CSV (RFC 4180) ───────────────────────────────────────────────────────────

export function toCsv(rows: Record<string, unknown>[], cols: string[]): string {
  const cell = (v: unknown) => { const s = v == null ? "" : String(v); return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s; };
  return [cols.join(","), ...rows.map((r) => cols.map((c) => cell(r[c])).join(","))].join("\n") + "\n";
}

export function parseCsv(text: string): Record<string, string>[] {
  const rows: string[][] = []; let row: string[] = [], cur = "", q = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i]!;
    if (q) { if (ch === '"' && text[i + 1] === '"') { cur += '"'; i++; } else if (ch === '"') q = false; else cur += ch; continue; }
    if (ch === '"') q = true;
    else if (ch === ",") { row.push(cur); cur = ""; }
    else if (ch === "\n" || ch === "\r") { if (ch === "\r" && text[i + 1] === "\n") i++; row.push(cur); rows.push(row); row = []; cur = ""; }
    else cur += ch;
  }
  if (cur || row.length) { row.push(cur); rows.push(row); }
  const [head, ...body] = rows.filter((r) => r.some((c) => c.trim()));
  if (!head) return [];
  return body.map((r) => Object.fromEntries(head.map((h, i) => [h.trim(), (r[i] ?? "").trim()])));
}

/** Columns of the blind review sheet — deliberately NO agent outcome/reasoning/citations. */
export const SHEET_COLUMNS = ["finding_id", "repo", "class", "category", "cwe", "severity", "file", "line", "purl", "tools", "commit", "branch",
  "label", "sca_validity", "rationale", "evidence_file", "evidence_line"] as const;

export interface LabelImportRow { findingId: string; label: GtLabel; scaValidity?: string; rationale?: string; commitSha?: string; evidence: { file: string; line?: number }[] }

/** Validate a filled-in sheet. Rows left without a label are skipped; bad labels are reported. */
export function parseLabelSheet(csv: string): { rows: LabelImportRow[]; errors: string[] } {
  const rows: LabelImportRow[] = [], errors: string[] = [];
  parseCsv(csv).forEach((r, i) => {
    const label = r.label?.toLowerCase();
    if (!label) return;
    if (!GT_LABELS.includes(label as GtLabel)) { errors.push(`row ${i + 2}: unknown label "${r.label}" (use ${GT_LABELS.join(" | ")})`); return; }
    if (!/^[0-9a-f-]{36}$/i.test(r.finding_id ?? "")) { errors.push(`row ${i + 2}: bad finding_id`); return; }
    const line = Number(r.evidence_line);
    rows.push({
      findingId: r.finding_id!, label: label as GtLabel, scaValidity: r.sca_validity || undefined, rationale: r.rationale || undefined,
      commitSha: r.commit || undefined,
      evidence: r.evidence_file ? [{ file: r.evidence_file, line: Number.isFinite(line) && line > 0 ? line : undefined }] : [],
    });
  });
  return { rows, errors };
}

// ─── metrics A–E ──────────────────────────────────────────────────────────────

export interface EvalCell {
  findingId: string; strategy: string; outcome: string; confidence?: number | null; error?: string | null;
  tokens?: number | null; llmCalls?: number | null; latencyMs?: number | null;
  citations?: unknown[] | null; signals?: Record<string, any> | null;
}
export interface EvalTruth { label: GtLabel; severity: string; split: Split; findingClass: string }

const pct = (k: number, n: number) => (n ? Math.round((1000 * k) / n) / 10 : null);
const ci = (k: number, n: number) => { const w = wilson(k, n); return w ? [Math.round(w[0] * 1000) / 10, Math.round(w[1] * 1000) / 10] : null; };
const quantile = (xs: number[], q: number) => { if (!xs.length) return null; const s = [...xs].sort((a, b) => a - b); return s[Math.min(s.length - 1, Math.floor(q * s.length))]!; };

export function computeEval(cells: EvalCell[], truth: Map<string, EvalTruth>, opts: { split?: Split | "all"; noAutoCloseFloor?: Severity; minConfidence?: number } = {}) {
  const split = opts.split ?? "holdout";
  const inScope = cells.filter((c) => { const t = truth.get(c.findingId); return t && (split === "all" || t.split === split); });
  const strategies = [...new Set(inScope.map((c) => c.strategy))].sort();
  return strategies.map((strategy) => {
    const cs = inScope.filter((c) => c.strategy === strategy);
    const out = (c: EvalCell) => (c.error ? "inconclusive" : c.outcome);
    const of = (labels: GtLabel[]) => cs.filter((c) => labels.includes(truth.get(c.findingId)!.label));
    const count = (xs: EvalCell[], o: string) => xs.filter((c) => out(c) === o).length;

    const fpTruth = of(["context_fp", "scanner_fp"]), tpTruth = of(["exploitable_tp"]), hard = of(["valid_not_exploitable"]);
    const decisive = [...tpTruth, ...fpTruth, ...hard];
    const tpCalls = decisive.filter((c) => out(c) === "supported_tp");
    const tpOnTp = count(tpTruth, "supported_tp"), fpOnTp = count(tpTruth, "refuted_fp");
    const fpOnFp = count(fpTruth, "refuted_fp"), tpOnFp = count(fpTruth, "supported_tp");

    // C — routing through the real disposition rules
    let toHuman = 0, autoClose = 0, backlog = 0;
    for (const c of cs) {
      const plan = planDisposition({
        findingId: c.findingId, outcome: out(c) as any, confidence: c.confidence ?? 0,
        escalateHuman: !!c.signals?.escalateHuman, reasoning: "", citations: (c.citations as any[]) ?? [],
      }, { findingId: c.findingId, title: "", severity: truth.get(c.findingId)!.severity, source: "oss" },
      { noAutoCloseFloor: opts.noAutoCloseFloor, minConfidence: opts.minConfidence });
      if (plan.route === "human-review") toHuman++; else if (plan.route === "hardening-backlog") backlog++; else autoClose++;
    }

    // D — grounding / provenance on committed verdicts
    const committed = cs.filter((c) => isCommitted(out(c)));
    const withProv = committed.filter((c) => c.signals?.provenance);
    const trusted = withProv.filter((c) => c.signals!.provenance.citationsTrusted === true).length;
    const status: Record<string, number> = {};
    for (const c of withProv) { const s = c.signals!.provenance.status ?? "unknown"; status[s] = (status[s] ?? 0) + 1; }
    const refs = cs.map((c) => c.signals?.refStats).filter(Boolean);
    const sum = (k: "ah" | "av", f: "total" | "valid") => refs.reduce((a, r: any) => a + (r?.[k]?.[f] ?? 0), 0);
    const unread = cs.map((c) => c.signals?.unreadableTurns).filter(Boolean);
    const sumU = (k: "ah" | "av", turns = false) => unread.reduce((a, u: any) => a + ((turns ? u?.turns?.[k] : u?.[k]) ?? 0), 0);

    // E — cost
    const tokens = cs.map((c) => c.tokens ?? 0), lat = cs.map((c) => c.latencyMs ?? 0);
    const correct = tpOnTp + fpOnFp;

    return {
      strategy,
      denominators: { cells: cs.length, confirmedTp: tpTruth.length, confirmedFp: fpTruth.length, hardening: hard.length, cannotDetermine: of(["cannot_determine"]).length, committed: committed.length },
      A_knownFp: { closurePct: pct(fpOnFp, fpTruth.length), falseAlarmPct: pct(tpOnFp, fpTruth.length), hardeningPct: pct(count(fpTruth, "hardening"), fpTruth.length), inconclusivePct: pct(count(fpTruth, "inconclusive"), fpTruth.length) },
      B_tp: {
        recallPct: pct(tpOnTp, tpTruth.length), recallCI95: ci(tpOnTp, tpTruth.length),
        tpAutoClosePct: pct(fpOnTp, tpTruth.length), tpAutoCloseCI95: ci(fpOnTp, tpTruth.length),
        tpDowngradedToHardeningPct: pct(count(tpTruth, "hardening"), tpTruth.length),
        precisionPct: pct(tpCalls.filter((c) => truth.get(c.findingId)!.label === "exploitable_tp").length, tpCalls.length),
        hardening: { calledHardening: count(hard, "hardening"), calledTp: count(hard, "supported_tp"), calledFp: count(hard, "refuted_fp"), inconclusive: count(hard, "inconclusive") },
      },
      C_abstention: {
        inconclusivePct: pct(cs.filter((c) => out(c) === "inconclusive").length, cs.length),
        failedPct: pct(cs.filter((c) => c.error).length, cs.length),
        humanRoutePct: pct(toHuman, cs.length), backlogPct: pct(backlog, cs.length), autoClosePct: pct(autoClose, cs.length),
      },
      D_grounding: {
        committedWithProvenance: withProv.length, citationsTrustedPct: pct(trusted, withProv.length), revisionStatus: status,
        refValidity: refs.length ? { ah: `${sum("ah", "valid")}/${sum("ah", "total")}`, av: `${sum("av", "valid")}/${sum("av", "total")}` } : null,
        // contract turns the model failed to produce readably (ledger strategies only): unreadable/total
        unreadableTurns: unread.length ? { ah: `${sumU("ah")}/${sumU("ah", true)}`, av: `${sumU("av")}/${sumU("av", true)}` } : null,
      },
      E_cost: {
        avgTokens: cs.length ? Math.round(tokens.reduce((a, b) => a + b, 0) / cs.length) : 0,
        avgCalls: cs.length ? +(cs.reduce((a, c) => a + (c.llmCalls ?? 0), 0) / cs.length).toFixed(1) : 0,
        p50Ms: quantile(lat, 0.5), p95Ms: quantile(lat, 0.95),
        tokensPerCorrectVerdict: correct ? Math.round(tokens.reduce((a, b) => a + b, 0) / correct) : null,
      },
    };
  });
}
