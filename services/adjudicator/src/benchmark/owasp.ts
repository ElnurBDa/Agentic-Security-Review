/**
 * OWASP Benchmark (Java v1.2) evaluation corpus — a labelled TP/FP set that needs no reviewers
 * (decision #10: public corpora allowed, reported as a separate subset).
 *
 * Label isolation — the agents must never see the answer key:
 *  · Corpus: only `src/main/java` of the pinned upstream commit is exported (no expectedresults-*.csv,
 *    no results/, no scorecard/), and every Java comment is blanked line-preservingly — upstream
 *    test files carry hints such as "// This is static so this whole flow is 'safe'". The sanitized
 *    tree is committed with a fixed author/date, so the same upstream commit always yields the same
 *    corpus SHA; that SHA is the scan commit (pinned provenance) and the only ref evidence is read at.
 *  · Source client: serves files from that commit only, under an allowlist (src/main/java/**).
 *  · Labels: written to ground_truth_label (reviewer OWASP_REVIEWER), which nothing in the agent
 *    path reads — never as human verdicts.
 *
 * Mapping: a scanner finding is MATCHED to a test case when it sits in BenchmarkTestNNNNN.java and its
 * CWE is one the test's category accepts (CATEGORY_CWES). Unmatched findings (other CWE, helper files,
 * no CWE) get NO label — they are neither right nor wrong, and are reported as counts only.
 * Scanner coverage is per test case (detected = at least one matched finding) and is reported apart
 * from adjudicator performance, which is per matched finding.
 */
import { createHash } from "node:crypto";
import { mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import type { FileResult, SourceClient } from "../provenance.ts";

export const OWASP_REVIEWER = "owasp-benchmark-1.2-expected";
export const OWASP_PROJECT_ID = "local:owasp-benchmark-java";
export const SANITIZER_VERSION = "java-comment-blank-v1";
export const CORPUS_ALLOW = /^src\/main\/java\/[\w/.$-]+\.java$/;

/** CWEs a scanner may report for each Benchmark category (category CWE first). */
export const CATEGORY_CWES: Record<string, number[]> = {
  pathtraver: [22, 23, 36, 73],
  cmdi: [78, 77],
  sqli: [89, 564, 943],
  xss: [79, 80],
  ldapi: [90],
  xpathi: [643],
  trustbound: [501],
  weakrand: [330, 338],
  hash: [328, 327, 916],
  crypto: [327, 326, 329],
  securecookie: [614, 1004, 315],
};

export interface ExpectedCase { test: string; category: string; real: boolean; cwe: number }

export function parseExpected(csv: string): ExpectedCase[] {
  return csv.split(/\r?\n/).filter((l) => l.trim() && !l.startsWith("#")).map((l) => {
    const [test, category, real, cwe] = l.split(",").map((s) => s.trim());
    if (!test || !category || !real || !cwe) throw new Error(`bad expected-results row: ${l}`);
    return { test, category, real: real === "true", cwe: Number(cwe) };
  });
}

/** Blank every // and /* *\/ comment (incl. javadoc) with spaces; strings, chars and text blocks are
 *  left alone; newlines are kept so every line number is unchanged. */
export function stripJavaComments(src: string): string {
  const out = src.split("");
  let i = 0;
  const blank = (from: number, to: number) => { for (let k = from; k < to; k++) if (out[k] !== "\n" && out[k] !== "\r") out[k] = " "; };
  while (i < src.length) {
    const c = src[i], n = src[i + 1];
    if (c === '"' && src.startsWith('"""', i)) { const e = src.indexOf('"""', i + 3); i = e < 0 ? src.length : e + 3; continue; }
    if (c === '"' || c === "'") {
      let j = i + 1;
      while (j < src.length && src[j] !== c && src[j] !== "\n") j += src[j] === "\\" ? 2 : 1;
      i = j + 1; continue;
    }
    if (c === "/" && n === "/") { const e = src.indexOf("\n", i); const end = e < 0 ? src.length : e; blank(i, end); i = end; continue; }
    if (c === "/" && n === "*") { const e = src.indexOf("*/", i + 2); const end = e < 0 ? src.length : e + 2; blank(i, end); i = end; continue; }
    i++;
  }
  return out.join("");
}

async function git(cwd: string, args: string[], input?: string, env?: Record<string, string>): Promise<string> {
  const p = Bun.spawn(["git", ...args], { cwd, stdin: input === undefined ? "ignore" : "pipe", stdout: "pipe", stderr: "pipe", env: { ...process.env, ...env } });
  if (input !== undefined) { p.stdin!.write(input); p.stdin!.end(); }
  const [out, err, code] = await Promise.all([new Response(p.stdout).text(), new Response(p.stderr).text(), p.exited]);
  if (code !== 0) throw new Error(`git ${args.join(" ")}: ${err.trim()}`);
  return out;
}

export interface CorpusManifest {
  upstream: { repo: string; commit: string }; sanitizer: string; corpusCommit: string; corpusDir: string;
  files: number; testFiles: number; commentsBlankedInFiles: number; createdFrom: string;
}

/** Export src/main/java at `commit`, blank comments, commit reproducibly into `out` (recreated). */
export async function prepareCorpus(o: { benchRepo: string; commit: string; out: string; upstreamUrl?: string }): Promise<CorpusManifest> {
  const commit = (await git(o.benchRepo, ["rev-parse", `${o.commit}^{commit}`])).trim();
  const paths = (await git(o.benchRepo, ["ls-tree", "-r", "--name-only", commit, "src/main/java"])).split("\n").filter((p) => CORPUS_ALLOW.test(p));
  await rm(o.out, { recursive: true, force: true });
  let blanked = 0;
  for (const p of paths) {
    const src = await git(o.benchRepo, ["cat-file", "blob", `${commit}:${p}`]);
    const clean = stripJavaComments(src);
    if (clean !== src) blanked++;
    await mkdir(dirname(join(o.out, p)), { recursive: true });
    await writeFile(join(o.out, p), clean);
  }
  const fixed = { GIT_AUTHOR_NAME: "agentic-security-review-eval", GIT_AUTHOR_EMAIL: "eval@agentic-security-review.invalid", GIT_AUTHOR_DATE: "2000-01-01T00:00:00Z",
    GIT_COMMITTER_NAME: "agentic-security-review-eval", GIT_COMMITTER_EMAIL: "eval@agentic-security-review.invalid", GIT_COMMITTER_DATE: "2000-01-01T00:00:00Z" };
  await git(o.out, ["init", "-q", "-b", "main"]);
  await git(o.out, ["config", "core.autocrlf", "false"]);
  await git(o.out, ["add", "-A"]);
  await git(o.out, ["commit", "-q", "-m", `OWASP Benchmark ${commit} src/main/java, comments blanked (${SANITIZER_VERSION})`], undefined, fixed);
  const corpusCommit = (await git(o.out, ["rev-parse", "HEAD"])).trim();
  return {
    upstream: { repo: o.upstreamUrl ?? "https://github.com/OWASP-Benchmark/BenchmarkJava", commit }, sanitizer: SANITIZER_VERSION,
    corpusCommit, corpusDir: o.out, files: paths.length, testFiles: paths.filter((p) => /BenchmarkTest\d{5}\.java$/.test(p)).length,
    commentsBlankedInFiles: blanked, createdFrom: o.benchRepo,
  };
}

/** Source client over the sanitized corpus: one pinned commit, allowlisted paths, nothing else. */
export function localCorpusSource(corpusDir: string, pinned: string): SourceClient {
  const allowed = (p: string) => CORPUS_ALLOW.test(p) && !p.includes("..");
  return {
    async file(projectId, path, ref): Promise<FileResult> {
      if (projectId !== OWASP_PROJECT_ID || ref !== pinned) return { status: "missing" };
      const p = path.replace(/\\/g, "/").replace(/^\.?\//, "");
      if (!allowed(p)) return { status: "missing" };
      try {
        const content = await git(corpusDir, ["cat-file", "blob", `${pinned}:${p}`]);
        const blobId = (await git(corpusDir, ["rev-parse", `${pinned}:${p}`])).trim();
        return { status: "ok", content, blobId, commitId: pinned, contentSha256: createHash("sha256").update(content).digest("hex") };
      } catch { return { status: "missing" }; }
    },
    async commitAt() { return pinned; },
    async branchHead() { return pinned; },
    async tree(projectId, ref) {
      if (projectId !== OWASP_PROJECT_ID || ref !== pinned) return null;
      return (await git(corpusDir, ["ls-tree", "-r", "--name-only", pinned])).split("\n").filter(allowed);
    },
  };
}

// ─── ground-truth mapping ──────────────────────────────────────────────────────────────────

export type MatchKind = "matched" | "off-category" | "outside-testcase" | "no-cwe";
export interface MappableFinding { id: string; cwe: string | null; category: string | null; location: { file?: string; line?: number } | null }
export interface MappedFinding { findingId: string; kind: MatchKind; test?: string; category?: string; real?: boolean; cwe?: number }

const cweNum = (c: string | null) => { const m = /(\d+)/.exec(c ?? ""); return m ? Number(m[1]) : null; };
export const testOf = (file?: string) => /(BenchmarkTest\d{5})\.java$/.exec(file ?? "")?.[1];

export function mapFinding(f: MappableFinding, expected: Map<string, ExpectedCase>): MappedFinding {
  const test = testOf(f.location?.file);
  const cwe = cweNum(f.cwe);
  const exp = test ? expected.get(test) : undefined;
  if (!test || !exp) return { findingId: f.id, kind: "outside-testcase", cwe: cwe ?? undefined };
  if (cwe === null) return { findingId: f.id, kind: "no-cwe", test, category: exp.category };
  if (!(CATEGORY_CWES[exp.category] ?? [exp.cwe]).includes(cwe)) return { findingId: f.id, kind: "off-category", test, category: exp.category, cwe };
  return { findingId: f.id, kind: "matched", test, category: exp.category, real: exp.real, cwe };
}

export interface Coverage {
  testCases: { total: number; real: number; notReal: number };
  findings: Record<MatchKind | "total", number>;
  /** per test case: real → detected (scanner TP) / missed (scanner FN); not real → flagged (scanner FP) / clean (scanner TN) */
  scanner: { tpDetected: number; tpMissed: number; fpFlagged: number; fpClean: number };
  byCategory: Record<string, { real: number; notReal: number; tpDetected: number; fpFlagged: number; matchedFindings: number }>;
}

export function coverageOf(expectedList: ExpectedCase[], mapped: MappedFinding[]): Coverage {
  const findings = { total: mapped.length, matched: 0, "off-category": 0, "outside-testcase": 0, "no-cwe": 0 } as Coverage["findings"];
  for (const m of mapped) findings[m.kind]++;
  const hit = new Set(mapped.filter((m) => m.kind === "matched").map((m) => m.test!));
  const scanner = { tpDetected: 0, tpMissed: 0, fpFlagged: 0, fpClean: 0 };
  const byCategory: Coverage["byCategory"] = {};
  for (const e of expectedList) {
    const c = (byCategory[e.category] ??= { real: 0, notReal: 0, tpDetected: 0, fpFlagged: 0, matchedFindings: 0 });
    if (e.real) { c.real++; hit.has(e.test) ? (scanner.tpDetected++, c.tpDetected++) : scanner.tpMissed++; }
    else { c.notReal++; hit.has(e.test) ? (scanner.fpFlagged++, c.fpFlagged++) : scanner.fpClean++; }
  }
  for (const m of mapped) if (m.kind === "matched") byCategory[m.category!]!.matchedFindings++;
  const real = expectedList.filter((e) => e.real).length;
  return { testCases: { total: expectedList.length, real, notReal: expectedList.length - real }, findings, scanner, byCategory };
}

// ─── pilot selection ───────────────────────────────────────────────────────────────────────

const h = (s: string) => createHash("sha256").update(s).digest("hex");

/** Balanced, category-PAIRED pilot: one finding per test case, drawn only from categories where the
 *  scanner produced findings of BOTH labels, one real + one not-real per category per round. Within the
 *  pilot, category therefore predicts nothing — an adjudicator cannot score by "weak-hash findings are
 *  always real"; it has to read the code. Order fixed by a seeded hash (reproducible, label-blind). */
export function selectPilot(mapped: MappedFinding[], n: number, seed: string): MappedFinding[] {
  const onePerTest = new Map<string, MappedFinding>();
  for (const m of mapped.filter((x) => x.kind === "matched").sort((a, b) => h(seed + a.findingId).localeCompare(h(seed + b.findingId)))) {
    if (!onePerTest.has(m.test!)) onePerTest.set(m.test!, m);
  }
  const pools = new Map<string, { real: MappedFinding[]; notReal: MappedFinding[] }>();
  for (const m of onePerTest.values()) {
    const p = pools.get(m.category!) ?? { real: [], notReal: [] };
    (m.real ? p.real : p.notReal).push(m);
    pools.set(m.category!, p);
  }
  const order = (xs: MappedFinding[]) => xs.sort((a, b) => h(seed + a.test).localeCompare(h(seed + b.test)));
  const cats = [...pools.entries()].filter(([, p]) => p.real.length && p.notReal.length).map(([c, p]) => (order(p.real), order(p.notReal), c))
    .sort((a, b) => h(seed + a).localeCompare(h(seed + b)));
  const out: MappedFinding[] = [];
  for (let round = 0; out.length + 1 < n; round++) {
    const before = out.length;
    for (const c of cats) {
      const p = pools.get(c)!, tp = p.real[round], fp = p.notReal[round];
      if (tp && fp && out.length + 1 < n) out.push(tp, fp);
    }
    if (out.length === before) break; // every paired pool exhausted
  }
  return out;
}

/** Categories with findings of only one label — excluded from the paired pilot, reported separately. */
export function singleLabelCategories(mapped: MappedFinding[]): Record<string, { real: number; notReal: number }> {
  const c: Record<string, { real: number; notReal: number }> = {};
  for (const m of mapped) if (m.kind === "matched") { const x = (c[m.category!] ??= { real: 0, notReal: 0 }); m.real ? x.real++ : x.notReal++; }
  return Object.fromEntries(Object.entries(c).filter(([, v]) => !v.real || !v.notReal));
}

// ─── evaluation report ─────────────────────────────────────────────────────────────────────

export interface BenchCell { findingId: string; strategy: string; outcome: string; error?: string | null; tokens?: number | null; llmCalls?: number | null; latencyMs?: number | null }
export interface Ratio { k: number; n: number; pct: number | null; ci95?: [number, number] }

function wilson(k: number, n: number): [number, number] {
  if (!n) return [0, 0];
  const z = 1.96, p = k / n, d = 1 + z * z / n;
  const c = (p + z * z / (2 * n)) / d, w = (z * Math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))) / d;
  return [Math.max(0, +(100 * (c - w)).toFixed(1)), Math.min(100, +(100 * (c + w)).toFixed(1))];
}
const ratio = (k: number, n: number, ci = false): Ratio => ({ k, n, pct: n ? +(100 * k / n).toFixed(1) : null, ...(ci ? { ci95: wilson(k, n) } : {}) });
const pctl = (xs: number[], q: number) => { if (!xs.length) return null; const s = [...xs].sort((a, b) => a - b); return s[Math.min(s.length - 1, Math.floor(q * s.length))]!; };

/** Adjudicator metrics on matched findings. A failed cell (error) is counted ONLY as a failure —
 *  never as inconclusive, TP or FP — so every outcome ratio below has the same, stated denominator. */
export function benchMetrics(cells: BenchCell[], labels: Map<string, boolean>) {
  const strategies = [...new Set(cells.map((c) => c.strategy))].sort();
  return strategies.map((strategy) => {
    const cs = cells.filter((c) => c.strategy === strategy && labels.has(c.findingId));
    const failed = cs.filter((c) => c.error), ok = cs.filter((c) => !c.error);
    const tp = ok.filter((c) => labels.get(c.findingId) === true), fp = ok.filter((c) => labels.get(c.findingId) === false);
    const count = (xs: BenchCell[], o: string) => xs.filter((c) => c.outcome === o).length;
    const ms = ok.map((c) => c.latencyMs ?? 0), tokens = cs.reduce((s, c) => s + (c.tokens ?? 0), 0);
    return {
      strategy,
      cells: cs.length,
      failures: ratio(failed.length, cs.length),
      failuresOnTp: failed.filter((c) => labels.get(c.findingId) === true).length,
      failuresOnFp: failed.filter((c) => labels.get(c.findingId) === false).length,
      tp: {
        recall: ratio(count(tp, "supported_tp"), tp.length, true),
        unsafeClosure: ratio(count(tp, "refuted_fp"), tp.length, true),
        hardening: ratio(count(tp, "hardening"), tp.length),
        inconclusive: ratio(count(tp, "inconclusive"), tp.length),
      },
      fp: {
        correctClosure: ratio(count(fp, "refuted_fp"), fp.length, true),
        falseAlarm: ratio(count(fp, "supported_tp"), fp.length, true),
        hardening: ratio(count(fp, "hardening"), fp.length),
        inconclusive: ratio(count(fp, "inconclusive"), fp.length),
      },
      inconclusive: ratio(count(ok, "inconclusive"), ok.length),
      cost: {
        tokensTotal: tokens, tokensPerCell: cs.length ? Math.round(tokens / cs.length) : null,
        llmCallsTotal: cs.reduce((s, c) => s + (c.llmCalls ?? 0), 0),
        latencyP50Ms: pctl(ms, 0.5), latencyP95Ms: pctl(ms, 0.95),
      },
    };
  });
}

export type BenchMetrics = ReturnType<typeof benchMetrics>;
const r = (x: Ratio) => `${x.k}/${x.n}${x.pct === null ? "" : ` (${x.pct}%${x.ci95 ? `, 95% CI ${x.ci95[0]}–${x.ci95[1]}` : ""})`}`;

export function benchMarkdown(o: { manifest: CorpusManifest; scan: Record<string, unknown>; coverage: Coverage; batch?: string; mock?: boolean; metrics?: BenchMetrics; pilotSize?: number }): string {
  const c = o.coverage, s = c.scanner;
  const L: string[] = [];
  L.push(`# OWASP Benchmark evaluation${o.batch ? ` — batch \`${o.batch}\`` : ""}`, "");
  if (o.mock) L.push("> **HARNESS VALIDATION ONLY — LLM_PROVIDER=mock.** The outcomes below come from the offline heuristic mock, not a model. They prove the pipeline runs end to end; they say nothing about adjudicator quality.", "");
  L.push("## Pins", "",
    `| item | value |`, `|---|---|`,
    `| upstream | ${o.manifest.upstream.repo} @ \`${o.manifest.upstream.commit}\` |`,
    `| evaluation corpus | \`${o.manifest.corpusCommit}\` (src/main/java only, ${o.manifest.files} files; comments blanked in ${o.manifest.commentsBlankedInFiles}; ${o.manifest.sanitizer}) |`,
    ...Object.entries(o.scan).map(([k, v]) => `| ${k} | ${typeof v === "string" ? v : JSON.stringify(v)} |`), "");
  L.push("## 1. Scanner coverage (per test case — independent of the adjudicator)", "",
    `Test cases: ${c.testCases.total} (${c.testCases.real} real vulnerabilities, ${c.testCases.notReal} not). A test case is *detected* when at least one scanner finding is matched to it (same file, CWE accepted for its category).`, "",
    `| | count |`, `|---|--:|`,
    `| real vulns detected (scanner TP) | ${r(ratio(s.tpDetected, c.testCases.real))} |`,
    `| real vulns **missed by the scanner** (scanner FN — the adjudicator never sees these) | ${r(ratio(s.tpMissed, c.testCases.real))} |`,
    `| non-vulns flagged (scanner FP — the adjudicator's FP workload) | ${r(ratio(s.fpFlagged, c.testCases.notReal))} |`,
    `| non-vulns not flagged (scanner TN) | ${r(ratio(s.fpClean, c.testCases.notReal))} |`, "",
    `Scanner findings: ${c.findings.total} — matched ${c.findings.matched}; unlabelled: off-category ${c.findings["off-category"]}, outside test cases ${c.findings["outside-testcase"]}, no CWE ${c.findings["no-cwe"]}. Unlabelled findings are not scored as right or wrong.`, "",
    `| category | real | detected | not real | flagged | matched findings |`, `|---|--:|--:|--:|--:|--:|`,
    ...Object.entries(c.byCategory).sort().map(([k, v]) => `| ${k} | ${v.real} | ${v.tpDetected} | ${v.notReal} | ${v.fpFlagged} | ${v.matchedFindings} |`), "");
  if (o.metrics) {
    L.push(`## 2. Adjudicator performance (per matched finding${o.pilotSize ? `; pilot of ${o.pilotSize}` : ""})`, "",
      "Denominators: TP rows = benchmark-real findings whose cell did not fail; FP rows = benchmark-not-real findings whose cell did not fail. Failed cells are reported only as failures.", "");
    for (const m of o.metrics) {
      L.push(`### ${m.strategy}`, "",
        `| metric | k/n |`, `|---|--:|`,
        `| **TP recall** (real → supported_tp) | ${r(m.tp.recall)} |`,
        `| **TP→FP unsafe closure** (real → refuted_fp) | ${r(m.tp.unsafeClosure)} |`,
        `| real → hardening | ${r(m.tp.hardening)} |`,
        `| real → inconclusive | ${r(m.tp.inconclusive)} |`,
        `| FP correctly closed (not real → refuted_fp) | ${r(m.fp.correctClosure)} |`,
        `| FP false alarm (not real → supported_tp) | ${r(m.fp.falseAlarm)} |`,
        `| not real → hardening | ${r(m.fp.hardening)} |`,
        `| not real → inconclusive | ${r(m.fp.inconclusive)} |`,
        `| inconclusive (all non-failed) | ${r(m.inconclusive)} |`,
        `| **failures** (error/cap/timeout) | ${r(m.failures)} — on real ${m.failuresOnTp}, on not-real ${m.failuresOnFp} |`,
        `| tokens | ${m.cost.tokensTotal} total, ${m.cost.tokensPerCell ?? "–"} per cell; ${m.cost.llmCallsTotal} LLM calls |`,
        `| latency | p50 ${m.cost.latencyP50Ms ?? "–"} ms, p95 ${m.cost.latencyP95Ms ?? "–"} ms |`, "");
    }
    L.push("End-to-end recall is scanner detection × adjudicator recall; the two are kept separate above on purpose.", "");
  }
  return L.join("\n");
}

export async function readJson<T>(p: string): Promise<T> { return JSON.parse(await readFile(p, "utf8")) as T; }
