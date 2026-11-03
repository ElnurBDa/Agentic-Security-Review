/**
 * Ground-truth CLI commands (assessment §8):
 *   gt:sheet   build a BLIND review sheet (CSV) from candidate pools — no agent output in it
 *   gt:import  load one reviewer's filled-in sheet
 *   gt:status  coverage per stratum, reviewer agreement (κ), disputes, split sizes
 *   eval       metrics A–E for a batch against consensus labels; every run is logged
 */
import { mkdir, readFile, writeFile } from "node:fs/promises";
import {
  listGroundTruth, logEvalRun, randomOpenFindings, readBatch, reviewSheetRows, sampleHumanFpFindings, upsertGroundTruthLabel,
} from "@agentic-security-review/ingestion/queries";
import {
  cohenKappa, computeEval, consensus, groupKeyOf, parseLabelSheet, SHEET_COLUMNS, splitOf, toCsv,
  type EvalTruth, type GtLabel, type ReviewerLabel,
} from "./groundtruth.ts";
import type { Severity } from "../disposition/dispatch.ts";

/** Findings where two strategies in a batch disagree TP vs FP — the most informative to label. */
export function disagreements(rows: { findingId: string; strategy: string; outcome: string; error?: string | null }[], a: string, b: string): string[] {
  const by = (s: string) => new Map(rows.filter((r) => r.strategy === s && !r.error).map((r) => [r.findingId, r.outcome]));
  const ma = by(a), mb = by(b);
  return [...ma].filter(([fid, oa]) => { const ob = mb.get(fid); return ob && oa !== ob && [oa, ob].every((o) => o === "supported_tp" || o === "refuted_fp"); }).map(([fid]) => fid);
}

const REVIEW_GUIDE = `# Blind review — how to label

Label each row from the CODE at the given commit (or the repo default branch if blank). Agent verdicts
are deliberately NOT shown; do not look them up. Two reviewers label independently; do not compare
notes before both have finished.

| label | meaning |
|---|---|
| exploitable_tp | real, exploitable, actionable as deployed |
| valid_not_exploitable | real weakness / hardening gap, not exploitable as deployed |
| context_fp | the pattern exists but context makes it safe (control, unreachable, test, constant…) |
| scanner_fp | the scanner is wrong (no such pattern / wrong match) |
| cannot_determine | the code available does not settle it |

SCA rows: also fill sca_validity = present-runtime | present-dev-only | not-present | unknown.
Put the decisive line in evidence_file / evidence_line and one sentence in rationale.
`;

export async function gtSheet(a: { batch?: string; disagree?: string; random?: number; seed?: string; fpAudit?: number; ids?: string; out: string }) {
  const ids = new Set<string>();
  const add = (xs: string[], why: string) => { const before = ids.size; xs.forEach((x) => ids.add(x)); console.log(`  + ${ids.size - before} ${why}`); };
  if (a.batch && a.disagree) {
    const [s1, s2] = a.disagree.split(",");
    add(disagreements((await readBatch(a.batch)) as any[], s1!, s2!), `TP/FP disagreements ${s1} vs ${s2} in ${a.batch}`);
  }
  if (a.random) add(await randomOpenFindings({ limit: a.random, seed: a.seed ?? "gt-v1" }), `random open-queue findings (seed ${a.seed ?? "gt-v1"})`);
  if (a.fpAudit) add((await sampleHumanFpFindings({ limit: a.fpAudit })).map((r) => r.id), `human "Not an Issue" labels to audit`);
  if (a.ids) add(a.ids.split(",").map((s) => s.trim()).filter(Boolean), "explicit ids");
  const rows = (await reviewSheetRows([...ids])).map((r) => ({
    finding_id: r.findingId, repo: r.repo, class: r.findingClass, category: r.category, cwe: r.cwe, severity: r.severity,
    file: r.file, line: r.line ?? "", purl: r.purl, tools: r.tools, commit: r.commitSha, branch: r.branch,
  }));
  // order by id so the sheet order leaks nothing about which pool a row came from
  rows.sort((x, y) => x.finding_id.localeCompare(y.finding_id));
  await writeFile(a.out, toCsv(rows, [...SHEET_COLUMNS]));
  await writeFile(a.out.replace(/\.csv$/i, "") + ".README.md", REVIEW_GUIDE);
  console.log(`= ${rows.length} findings → ${a.out} (+ .README.md). Give each reviewer their own copy. =`);
}

export async function gtImport(a: { file: string; reviewer: string; role: "primary" | "secondary" | "adjudicator" }) {
  const { rows, errors } = parseLabelSheet(await readFile(a.file, "utf8"));
  for (const e of errors) console.error(`  ! ${e}`);
  for (const r of rows) await upsertGroundTruthLabel({ ...r, reviewer: a.reviewer, role: a.role, blind: true });
  console.log(`= imported ${rows.length} labels from ${a.reviewer} (${a.role}); ${errors.length} rejected =`);
}

/** Consensus label + split + stratum for every labelled finding. */
export async function truthTable(): Promise<{ truth: Map<string, EvalTruth & { status: string }>; byFinding: Map<string, ReviewerLabel[]> }> {
  const labels = (await listGroundTruth()) as ReviewerLabel[];
  const byFinding = new Map<string, ReviewerLabel[]>();
  for (const l of labels) byFinding.set(l.findingId, [...(byFinding.get(l.findingId) ?? []), l]);
  const meta = new Map((await reviewSheetRows([...byFinding.keys()])).map((r) => [r.findingId, r]));
  const truth = new Map<string, EvalTruth & { status: string }>();
  for (const [fid, ls] of byFinding) {
    const c = consensus(ls), m = meta.get(fid);
    if (!c.label || !m) continue;
    truth.set(fid, { label: c.label, status: c.status, severity: m.severity, findingClass: m.findingClass, split: splitOf(groupKeyOf({ repositoryId: m.repositoryId, category: m.category })) });
  }
  return { truth, byFinding };
}

export async function gtStatus() {
  const { truth, byFinding } = await truthTable();
  const pairs: [GtLabel, GtLabel][] = [];
  let disputed = 0, single = 0;
  for (const ls of byFinding.values()) {
    const p = ls.find((l) => l.role === "primary"), s = ls.find((l) => l.role === "secondary");
    if (p && s) pairs.push([p.label, s.label]);
    const c = consensus(ls);
    if (c.status === "disputed") disputed++;
    if (c.status === "single") single++;
  }
  const strata: Record<string, Record<string, number>> = {};
  for (const t of truth.values()) {
    const k = `${t.findingClass}/${["critical", "high"].includes(t.severity) ? "crit-high" : "med-low"}/${t.split}`;
    strata[k] ??= {}; strata[k]![t.label] = (strata[k]![t.label] ?? 0) + 1;
  }
  const kappa = cohenKappa(pairs);
  console.log(JSON.stringify({
    labelledFindings: byFinding.size, withConsensus: truth.size, disputed, singleReviewer: single,
    kappa: kappa == null ? null : +kappa.toFixed(3), kappaPairs: pairs.length,
    kappaVerdict: kappa == null ? "no double-reviewed findings yet" : kappa >= 0.6 ? "usable (κ ≥ 0.6)" : "NOT usable (κ < 0.6) — retrain/clarify the guide",
    strata,
  }, null, 2));
}

export async function evalBatch(a: { batch: string; split?: "tune" | "holdout" | "all"; purpose?: string; floor?: Severity }) {
  const split = a.split ?? "holdout";
  const { truth } = await truthTable();
  const cells = (await readBatch(a.batch)) as any[];
  const metrics = computeEval(cells, truth, { split, noAutoCloseFloor: a.floor });
  const out = { batch: a.batch, split, labelledInScope: [...truth.values()].filter((t) => split === "all" || t.split === split).length, metrics };
  await mkdir("./data/reports", { recursive: true });
  await writeFile(`./data/reports/${a.batch}.eval-${split}.json`, JSON.stringify(out, null, 2));
  await logEvalRun({ batchLabel: a.batch, split, purpose: a.purpose, summary: { strategies: metrics.map((m) => m.strategy), labelled: out.labelledInScope } });
  console.log(JSON.stringify(out, null, 2).slice(0, 3000));
  console.log(`\nwritten: data/reports/${a.batch}.eval-${split}.json  (run logged${split === "holdout" ? " — HOLDOUT access recorded" : ""})`);
}
