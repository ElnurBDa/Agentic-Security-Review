import { describe, expect, test } from "bun:test";
import { mkdtemp, mkdir, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  OWASP_PROJECT_ID, benchMetrics, coverageOf, localCorpusSource, mapFinding, parseExpected, prepareCorpus, selectPilot, singleLabelCategories,
  stripJavaComments, type ExpectedCase, type MappedFinding,
} from "../src/benchmark/owasp.ts";

const git = (cwd: string, ...args: string[]) => {
  const p = Bun.spawnSync(["git", ...args], { cwd, env: { ...process.env, GIT_AUTHOR_NAME: "t", GIT_AUTHOR_EMAIL: "t@t", GIT_COMMITTER_NAME: "t", GIT_COMMITTER_EMAIL: "t@t" } });
  if (p.exitCode !== 0) throw new Error(p.stderr.toString());
  return p.stdout.toString().trim();
};

describe("comment sanitizer", () => {
  test("blanks // and /* */ comments, keeps strings, chars and every line", () => {
    const src = [
      "/** header", " * @author x */",
      'String a = "not // a comment"; // This is static so this whole flow is \'safe\'',
      "char c = '/'; int b = 1; /* inline */ int d = 2;",
      'String u = "http://x/*y*/";',
      'String esc = "q\\"// still string";',
    ].join("\n");
    const out = stripJavaComments(src);
    expect(out.split("\n")).toHaveLength(src.split("\n").length);
    expect(out).not.toContain("safe");
    expect(out).not.toContain("header");
    expect(out).not.toContain("inline");
    expect(out).toContain('"not // a comment"');
    expect(out).toContain('"http://x/*y*/"');
    expect(out).toContain('"q\\"// still string"');
    expect(out).toContain("int d = 2;");
    expect(out.length).toBe(src.length); // columns preserved too
  });
});

describe("label isolation in the evaluation corpus", async () => {
  // a miniature upstream: test code with an answer-bearing comment, plus answer files outside src/main/java
  const up = await mkdtemp(join(tmpdir(), "owasp-up-"));
  await mkdir(join(up, "src/main/java/org/owasp/benchmark/testcode"), { recursive: true });
  await writeFile(join(up, "src/main/java/org/owasp/benchmark/testcode/BenchmarkTest00001.java"), "class A {\n  // This is static so this whole flow is 'safe'\n  void f() {}\n}\n");
  await writeFile(join(up, "expectedresults-1.2.csv"), "BenchmarkTest00001,sqli,false,89\n");
  await writeFile(join(up, "README.md"), "answers\n");
  git(up, "init", "-q"); git(up, "add", "-A"); git(up, "commit", "-q", "-m", "x");
  const head = git(up, "rev-parse", "HEAD");
  const out = join(await mkdtemp(join(tmpdir(), "owasp-corpus-")), "corpus");
  const m = await prepareCorpus({ benchRepo: up, commit: head, out });
  const src = localCorpusSource(out, m.corpusCommit);
  const path = "src/main/java/org/owasp/benchmark/testcode/BenchmarkTest00001.java";

  test("corpus holds only src/main/java, comments blanked, line numbers kept", async () => {
    expect(m).toMatchObject({ files: 1, testFiles: 1, commentsBlankedInFiles: 1, upstream: { commit: head } });
    const f = await src.file(OWASP_PROJECT_ID, path, m.corpusCommit);
    expect(f.status).toBe("ok");
    const text = (f as any).content as string;
    expect(text).not.toContain("safe");
    expect(text.split("\n")[2]).toBe("  void f() {}");
  });

  test("answer files, traversal, other refs and other projects are never served", async () => {
    for (const p of ["expectedresults-1.2.csv", "README.md", "src/main/java/../../expectedresults-1.2.csv", ".git/config"]) {
      expect((await src.file(OWASP_PROJECT_ID, p, m.corpusCommit)).status).toBe("missing");
    }
    expect((await src.file(OWASP_PROJECT_ID, path, head)).status).toBe("missing");       // upstream (unsanitized) commit
    expect((await src.file("123", path, m.corpusCommit)).status).toBe("missing");
    expect(await src.tree!(OWASP_PROJECT_ID, m.corpusCommit)).toEqual([path]);
  });

  test("the same upstream commit always yields the same corpus commit", async () => {
    const again = await prepareCorpus({ benchRepo: up, commit: head, out: join(await mkdtemp(join(tmpdir(), "owasp-c2-")), "c") });
    expect(again.corpusCommit).toBe(m.corpusCommit);
  });
});

const exp: ExpectedCase[] = parseExpected([
  "# test name, category, real vulnerability, cwe",
  "BenchmarkTest00001,sqli,true,89", "BenchmarkTest00002,sqli,false,89",
  "BenchmarkTest00003,xss,true,79", "BenchmarkTest00004,xss,false,79", "BenchmarkTest00005,cmdi,true,78",
].join("\n"));
const E = new Map(exp.map((e) => [e.test, e]));
const loc = (t: string) => ({ file: `src/main/java/org/owasp/benchmark/testcode/${t}.java`, line: 10 });

describe("ground-truth mapping", () => {
  test("matched only on same test file + accepted CWE; everything else stays unlabelled", () => {
    expect(mapFinding({ id: "a", cwe: "CWE-89", category: null, location: loc("BenchmarkTest00001") }, E)).toMatchObject({ kind: "matched", real: true });
    expect(mapFinding({ id: "b", cwe: "CWE-564", category: null, location: loc("BenchmarkTest00002") }, E)).toMatchObject({ kind: "matched", real: false });
    expect(mapFinding({ id: "c", cwe: "CWE-79", category: null, location: loc("BenchmarkTest00001") }, E).kind).toBe("off-category");
    expect(mapFinding({ id: "d", cwe: "CWE-89", category: null, location: { file: "src/main/java/org/owasp/benchmark/helpers/DatabaseHelper.java" } }, E).kind).toBe("outside-testcase");
    expect(mapFinding({ id: "e", cwe: null, category: null, location: loc("BenchmarkTest00003") }, E).kind).toBe("no-cwe");
  });

  test("scanner coverage is per test case: a missed real vuln is a scanner miss, not an adjudicator one", () => {
    const mapped: MappedFinding[] = [
      { findingId: "a", kind: "matched", test: "BenchmarkTest00001", category: "sqli", real: true, cwe: 89 },
      { findingId: "a2", kind: "matched", test: "BenchmarkTest00001", category: "sqli", real: true, cwe: 89 },
      { findingId: "b", kind: "matched", test: "BenchmarkTest00002", category: "sqli", real: false, cwe: 89 },
      { findingId: "c", kind: "off-category", test: "BenchmarkTest00003", category: "xss", cwe: 89 },
    ];
    const c = coverageOf(exp, mapped);
    expect(c.testCases).toEqual({ total: 5, real: 3, notReal: 2 });
    expect(c.scanner).toEqual({ tpDetected: 1, tpMissed: 2, fpFlagged: 1, fpClean: 1 });
    expect(c.findings).toMatchObject({ total: 4, matched: 3, "off-category": 1 });
  });
});

describe("pilot + metrics", () => {
  const mapped: MappedFinding[] = [];
  const cats = ["sqli", "xss", "cmdi", "hash", "crypto"];
  for (let i = 0; i < 100; i++) mapped.push({ findingId: `f${i}`, kind: "matched", test: `BenchmarkTest${String(i).padStart(5, "0")}`, category: cats[i % 5], real: i % 2 === 0, cwe: 1 });
  mapped.push({ findingId: "dup", kind: "matched", test: "BenchmarkTest00000", category: "sqli", real: true, cwe: 1 });

  test("balanced, paired within category, one finding per test case, reproducible", () => {
    const p = selectPilot(mapped, 40, "s1");
    expect(p).toHaveLength(40);
    expect(p.filter((x) => x.real)).toHaveLength(20);
    expect(new Set(p.map((x) => x.test)).size).toBe(40);
    for (const c of new Set(p.map((x) => x.category))) {  // category predicts nothing inside the pilot
      expect(p.filter((x) => x.category === c && x.real).length).toBe(p.filter((x) => x.category === c && !x.real).length);
    }
    expect(selectPilot(mapped, 40, "s1").map((x) => x.findingId)).toEqual(p.map((x) => x.findingId));
  });

  test("categories with only one label never enter the pilot", () => {
    const withTpOnly = [...mapped, ...Array.from({ length: 30 }, (_, i) => ({ findingId: `w${i}`, kind: "matched" as const, test: `BenchmarkTest9${String(i).padStart(4, "0")}`, category: "weakrand", real: true, cwe: 330 }))];
    expect(selectPilot(withTpOnly, 40, "s1").some((x) => x.category === "weakrand")).toBe(false);
    expect(singleLabelCategories(withTpOnly)).toEqual({ weakrand: { real: 30, notReal: 0 } });
  });

  test("failures are counted only as failures; ratios carry exact k/n", () => {
    const labels = new Map([["t1", true], ["t2", true], ["t3", true], ["f1", false], ["f2", false]]);
    const [m] = benchMetrics([
      { findingId: "t1", strategy: "b0", outcome: "supported_tp", tokens: 100, latencyMs: 10 },
      { findingId: "t2", strategy: "b0", outcome: "refuted_fp", tokens: 100, latencyMs: 20 },
      { findingId: "t3", strategy: "b0", outcome: "inconclusive", error: "cap", tokens: 50, latencyMs: 30 },
      { findingId: "f1", strategy: "b0", outcome: "refuted_fp", tokens: 100, latencyMs: 40 },
      { findingId: "f2", strategy: "b0", outcome: "inconclusive", tokens: 100, latencyMs: 50 },
      { findingId: "zz", strategy: "b0", outcome: "supported_tp" }, // unlabelled: ignored
    ], labels);
    expect(m!.cells).toBe(5);
    expect(m!.failures).toMatchObject({ k: 1, n: 5 });
    expect(m!.tp.recall).toMatchObject({ k: 1, n: 2 });
    expect(m!.tp.unsafeClosure).toMatchObject({ k: 1, n: 2 });
    expect(m!.fp.correctClosure).toMatchObject({ k: 1, n: 2 });
    expect(m!.inconclusive).toMatchObject({ k: 1, n: 4 });
    expect(m!.cost.tokensTotal).toBe(450);
  });
});
