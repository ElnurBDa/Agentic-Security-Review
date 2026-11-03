/**
 * OWASP Benchmark commands (evaluation only). Every command that touches the database refuses to run
 * unless DATABASE_URL names an `_eval` database — benchmark findings, labels and cells never reach
 * the production Hypothesis Base. None of these commands calls a model.
 *
 *   bench:owasp-prepare --bench <BenchmarkJava checkout> --commit <sha> --out <corpus dir>
 *   bench:owasp-map     --manifest <m.json> --expected <expectedresults-1.2.csv> --repo <name> [--scan-meta <json>]
 *   bench:owasp-pilot   [--n 40] [--seed owasp-pilot-v1]
 *   bench:owasp-report  [--batch <label>] [--mock]
 */
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { currentDatabaseName, findingsOfRepository, listGroundTruth, patchRepositoryMetadata, readBatch, upsertGroundTruthLabel } from "@agentic-security-review/ingestion/queries";
import {
  OWASP_PROJECT_ID, OWASP_REVIEWER, benchMarkdown, benchMetrics, coverageOf, localCorpusSource, mapFinding, parseExpected,
  prepareCorpus, readJson, selectPilot, singleLabelCategories, type CorpusManifest, type Coverage, type MappedFinding,
} from "./owasp.ts";
import type { AdjudicateDeps } from "../core/runner.ts";
import { FALLBACK_TOKENS } from "../experiment/variants.ts";
import { DEFAULT_CAPS } from "../core/models.ts";
import { abMarkdown, abTables, auditCase, plan, summarizeAudit, windowingOf, type CaseAudit, type EvidenceMode } from "./ab.ts";

const OUT = "./data/benchmark/owasp";

export async function requireEvalDatabase(): Promise<string> {
  const name = await currentDatabaseName();
  if (!/_eval$/.test(name)) throw new Error(`benchmark commands only run against an "_eval" database (connected to "${name}") — set DATABASE_URL to the evaluation DB`);
  return name;
}

/** Evidence source for `experiment --owasp-corpus <manifest> [--evidence radius|method]`: the pinned
 *  sanitized corpus, and (B only) the evaluation-only enclosing-method window. */
export async function owaspDeps(manifestPath: string, mode: EvidenceMode = "radius"): Promise<AdjudicateDeps> {
  await requireEvalDatabase();
  const m = await readJson<CorpusManifest>(manifestPath);
  return { source: localCorpusSource(m.corpusDir, m.corpusCommit), windowing: windowingOf(mode) };
}

/** Build every pilot case in one evidence mode — no model calls — and check what agents would see. */
export async function owaspEvidence(o: { manifest: string; ids: string; mode: EvidenceMode }) {
  await requireEvalDatabase();
  const m = await readJson<CorpusManifest>(o.manifest);
  const src = localCorpusSource(m.corpusDir, m.corpusCommit);
  const deps = await owaspDeps(o.manifest, o.mode);
  const ids = (await readFile(o.ids, "utf8")).trim().split(",").filter(Boolean);
  const cases: CaseAudit[] = [];
  for (const id of ids) cases.push(await auditCase(id, o.mode, m, src, deps));
  const summary = summarizeAudit(cases);
  await mkdir(OUT, { recursive: true });
  await writeFile(`${OUT}/evidence-${o.mode}.json`, JSON.stringify({ mode: o.mode, corpusCommit: m.corpusCommit, summary, cases }, null, 2));
  console.log(JSON.stringify(summary, null, 2));
  if (summary.leaks.length) throw new Error(`${summary.leaks.length} leakage problem(s) — do not run models on this configuration`);
  console.log(`\nwritten: ${OUT}/evidence-${o.mode}.json`);
}

/** Cost estimates for A and B + the combined hard cap (no model calls). Calls per cell from a mock batch. */
export async function owaspPlan(o: { mockBatch: string; strategies: string[]; concurrency: number; rateIn?: number; rateOut?: number }) {
  await requireEvalDatabase();
  const a = await readJson<{ summary: ReturnType<typeof summarizeAudit> }>(`${OUT}/evidence-radius.json`);
  const b = await readJson<{ summary: ReturnType<typeof summarizeAudit> }>(`${OUT}/evidence-method.json`);
  const calls: Record<string, number> = {};
  const cells = (await readBatch(o.mockBatch)) as any[];
  for (const s of o.strategies) { const cs = cells.filter((c) => c.strategy === s); calls[s] = cs.length ? cs.reduce((x, c) => x + (c.llmCalls ?? 0), 0) / cs.length : 1; }
  const p = plan({
    strategies: o.strategies, findings: a.summary.cases,
    baselineTokens: Object.fromEntries(o.strategies.map((s) => [s, FALLBACK_TOKENS[s] ?? FALLBACK_TOKENS["now-blind-neutral"]!])),
    callsPerCell: calls, charsA: a.summary.packetChars.total, charsB: b.summary.packetChars.total,
    perCellMax: DEFAULT_CAPS.maxTokens, concurrency: o.concurrency,
  });
  // USD (rates per 1M tokens): the input/output split is unknown before the run, so the expected cost
  // is a range (all tokens billed as input … all as output); the maximum is the hard cap at the higher rate
  const usd = o.rateIn !== undefined && o.rateOut !== undefined ? {
    ratesPer1M: { input: o.rateIn, output: o.rateOut },
    expectedUsd: { low: +(p.estTotal / 1e6 * Math.min(o.rateIn, o.rateOut)).toFixed(4), high: +(p.estTotal / 1e6 * Math.max(o.rateIn, o.rateOut)).toFixed(4) },
    maxExposureUsd: +(p.combinedCap / 1e6 * Math.max(o.rateIn, o.rateOut)).toFixed(4),
    perBatchMaxUsd: { A: +(p.capA / 1e6 * Math.max(o.rateIn, o.rateOut)).toFixed(4), B: +(p.capB / 1e6 * Math.max(o.rateIn, o.rateOut)).toFixed(4) },
  } : undefined;
  await writeFile(`${OUT}/plan.json`, JSON.stringify({ ...p, usd }, null, 2));
  console.log(JSON.stringify({ ...p, usd }, null, 2));
}

/** Paired A/B report from two batches. */
export async function owaspAb(o: { a: string; b: string; ids: string; mock?: boolean; prereg: string }) {
  await requireEvalDatabase();
  const ids = (await readFile(o.ids, "utf8")).trim().split(",").filter(Boolean);
  const labels = new Map<string, boolean>();
  for (const l of await listGroundTruth()) if (l.reviewer === OWASP_REVIEWER) labels.set(l.findingId, l.label === "exploitable_tp");
  const missing = ids.filter((id) => !labels.has(id));
  if (missing.length) throw new Error(`${missing.length} pilot ids have no benchmark label`);
  const load = async (batch: string, expected: EvidenceMode) => {
    const rows = (await readBatch(batch)) as any[];
    const wrong = rows.filter((r) => (r.config?.extra?.evalEvidence ?? "radius") !== expected);
    if (wrong.length) throw new Error(`batch ${batch}: ${wrong.length} cells were not run with evidence=${expected}`);
    return rows.map((r) => ({ findingId: r.findingId, strategy: r.strategy, outcome: r.outcome, error: r.error, tokens: r.tokens, latencyMs: r.latencyMs, llmCalls: r.llmCalls }));
  };
  const cellsA = await load(o.a, "radius"), cellsB = await load(o.b, "method");
  const auditA = await readJson<{ cases: CaseAudit[]; summary: ReturnType<typeof summarizeAudit> }>(`${OUT}/evidence-radius.json`);
  const auditB = await readJson<{ cases: CaseAudit[]; summary: ReturnType<typeof summarizeAudit> }>(`${OUT}/evidence-method.json`);
  const strategies = [...new Set([...cellsA, ...cellsB].map((c) => c.strategy))].sort();
  const per = abTables({ ids, labels, strategies, cellsA, cellsB, auditA: auditA.cases, auditB: auditB.cases });
  const md = abMarkdown({ batchA: o.a, batchB: o.b, per, auditA: auditA.summary, auditB: auditB.summary, mock: o.mock, prereg: o.prereg });
  const name = `ab-${o.a}-vs-${o.b}`;
  await writeFile(`${OUT}/${name}.md`, md);
  await writeFile(`${OUT}/${name}.json`, JSON.stringify({ a: o.a, b: o.b, mock: !!o.mock, per }, null, 2));
  console.log(md);
  console.log(`\nwritten: ${OUT}/${name}.md + .json`);
}


export async function owaspPrepare(o: { bench: string; commit: string; out: string }) {
  const m = await prepareCorpus({ benchRepo: o.bench, commit: o.commit, out: o.out });
  await writeFile(`${o.out}.manifest.json`, JSON.stringify(m, null, 2));
  console.log(JSON.stringify(m, null, 2));
  console.log(`\nmanifest: ${o.out}.manifest.json — scan ${o.out} and ingest with --commit ${m.corpusCommit}`);
}

export async function owaspMap(o: { manifest: string; expected: string; repo: string; scanMeta?: string }) {
  const dbName = await requireEvalDatabase();
  const manifest = await readJson<CorpusManifest>(o.manifest);
  const expectedList = parseExpected(await readFile(o.expected, "utf8"));
  const expected = new Map(expectedList.map((e) => [e.test, e]));
  const repoId = await patchRepositoryMetadata(o.repo, { gitlabProjectId: OWASP_PROJECT_ID, evalCorpus: manifest.corpusCommit });
  if (!repoId) throw new Error(`repository "${o.repo}" not found — ingest the SARIF first`);

  const findings = await findingsOfRepository(o.repo);
  const mapped = findings.map((f) => mapFinding({ id: f.id, cwe: f.cwe, category: f.category, location: f.location as any }, expected));
  let labelled = 0;
  for (const m of mapped) {
    if (m.kind !== "matched") continue;
    await upsertGroundTruthLabel({
      findingId: m.findingId, reviewer: OWASP_REVIEWER, role: "primary", label: m.real ? "exploitable_tp" : "scanner_fp",
      rationale: `OWASP Benchmark expected results: ${m.test} ${m.category} real=${m.real} (finding CWE-${m.cwe})`,
      commitSha: manifest.corpusCommit, blind: true,
    });
    labelled++;
  }
  const coverage = coverageOf(expectedList, mapped);
  const scan = o.scanMeta ? await readJson<Record<string, unknown>>(o.scanMeta) : {};
  await mkdir(OUT, { recursive: true });
  await writeFile(`${OUT}/mapping.json`, JSON.stringify({ database: dbName, repo: o.repo, repositoryId: repoId, manifest, scan, coverage, mapped }, null, 2));
  await writeFile(`${OUT}/coverage.md`, benchMarkdown({ manifest, scan, coverage }));
  console.log(benchMarkdown({ manifest, scan, coverage }));
  console.log(`\nlabels written: ${labelled} (reviewer ${OWASP_REVIEWER}) · ${OUT}/mapping.json + coverage.md`);
}

interface MappingFile { manifest: CorpusManifest; scan: Record<string, unknown>; coverage: Coverage; mapped: MappedFinding[] }

export async function owaspPilot(o: { n: number; seed: string }) {
  await requireEvalDatabase();
  const mf = await readJson<MappingFile>(`${OUT}/mapping.json`);
  const pilot = selectPilot(mf.mapped, o.n, o.seed);
  const byCat: Record<string, { real: number; notReal: number }> = {};
  for (const p of pilot) { const c = (byCat[p.category!] ??= { real: 0, notReal: 0 }); p.real ? c.real++ : c.notReal++; }
  const ids = pilot.map((p) => p.findingId);
  // the pilot file keeps labels for the report; the experiment is given ids only
  await writeFile(`${OUT}/pilot-${o.seed}.json`, JSON.stringify({ seed: o.seed, n: pilot.length, byCategory: byCat, excludedSingleLabelCategories: singleLabelCategories(mf.mapped), pilot }, null, 2));
  await writeFile(`${OUT}/pilot-${o.seed}.ids`, ids.join(","));
  const excluded = singleLabelCategories(mf.mapped);
  console.log(JSON.stringify({ seed: o.seed, n: pilot.length, real: pilot.filter((p) => p.real).length, notReal: pilot.filter((p) => !p.real).length, byCategory: byCat, excludedSingleLabelCategories: excluded }, null, 2));
  console.log(`\nids: ${OUT}/pilot-${o.seed}.ids`);
}

export async function owaspReport(o: { batch?: string; mock?: boolean }) {
  await requireEvalDatabase();
  const mf = await readJson<MappingFile>(`${OUT}/mapping.json`);
  const labels = new Map<string, boolean>();
  for (const l of await listGroundTruth()) if (l.reviewer === OWASP_REVIEWER) labels.set(l.findingId, l.label === "exploitable_tp");
  let metrics, pilotSize: number | undefined;
  if (o.batch) {
    const cells = (await readBatch(o.batch)) as any[];
    metrics = benchMetrics(cells.map((c) => ({ findingId: c.findingId, strategy: c.strategy, outcome: c.outcome, error: c.error, tokens: c.tokens, llmCalls: c.llmCalls, latencyMs: c.latencyMs })), labels);
    pilotSize = new Set(cells.map((c) => c.findingId)).size;
  }
  const md = benchMarkdown({ manifest: mf.manifest, scan: mf.scan, coverage: mf.coverage, batch: o.batch, mock: o.mock, metrics, pilotSize });
  const name = o.batch ? `report-${o.batch}` : "report-coverage";
  await writeFile(`${OUT}/${name}.md`, md);
  await writeFile(`${OUT}/${name}.json`, JSON.stringify({ batch: o.batch, mock: !!o.mock, coverage: mf.coverage, metrics }, null, 2));
  console.log(md);
  console.log(`\nwritten: ${OUT}/${name}.md + .json`);
}
