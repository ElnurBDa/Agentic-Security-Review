import { describe, expect, test } from "bun:test";
import { resolveRevision, snippetMatch, type FileResult, type SourceClient } from "../src/provenance.ts";
import { buildCase, makeFetcher, selectTraces } from "../src/evidence.ts";

/** In-memory GitLab: files[ref][path] = content; commits for inference / branch heads. */
function fakeGitlab(o: {
  files?: Record<string, Record<string, string>>; commitAt?: string | null; head?: string | null; errorPaths?: string[];
}): SourceClient & { refsRead: string[] } {
  const refsRead: string[] = [];
  return {
    refsRead,
    async file(_p, path, ref): Promise<FileResult> {
      refsRead.push(ref);
      if (o.errorPaths?.includes(path)) return { status: "error", detail: "HTTP 500" };
      const c = o.files?.[ref]?.[path];
      return c == null ? { status: "missing" } : { status: "ok", content: c, blobId: `blob-${path}`, commitId: ref };
    },
    async commitAt() { return o.commitAt ?? null; },
    async branchHead() { return o.head ?? null; },
  };
}

const lines = (n: number, at: Record<number, string> = {}) => Array.from({ length: n }, (_, i) => at[i + 1] ?? `line ${i + 1}`).join("\n");
const SINK = "db.query(`SELECT * FROM t WHERE id=${id}`)";

function detail(o: { commit?: string; scannedAt?: string; branch?: string; flows?: any[]; human?: boolean } = {}) {
  return {
    id: "f1", title: "SQL Injection", category: "SQL Injection", primaryCwe: "CWE-89", normalizedSeverity: "high",
    findingClass: "sast", repositoryId: "r1", primaryLocation: { file: "src/db.ts", line: 20 },
    repository: { defaultBranch: "main", metadata: { gitlabProjectId: 7 } },
    verdicts: o.human ? [{ decidedBy: "human", superseded: false, outcome: "refuted_fp" }] : [],
    observations: [{
      observedAt: "2026-10-10T00:00:00Z", message: "taint", tool: { key: "semgrep" },
      scan: { commitSha: o.commit, branch: o.branch, scannedAt: o.scannedAt, ingestedAt: "2026-10-10T01:00:00Z" },
      codeFlows: o.flows ?? [{ nodes: [
        { role: "source", file: "src/api.ts", line: 5, snippet: "const id = req.query.id" },
        { role: "sink", file: "src/db.ts", line: 20, snippet: SINK },
      ] }],
    }],
  };
}
const files = (sinkLine = SINK) => ({ "src/db.ts": lines(40, { 20: sinkLine }), "src/api.ts": lines(10, { 5: "const id = req.query.id" }) });

describe("revision resolution", () => {
  test("scan commit → pinned; fetches use exactly that sha", async () => {
    const gl = fakeGitlab({ files: { abc1234: files() } });
    const c = (await buildCase("f1", { source: gl, loadDetail: async () => detail({ commit: "abc1234" }), isStale: async () => false }))!;
    expect(c.provenance.revision).toMatchObject({ status: "pinned", resolvedSha: "abc1234" });
    expect(new Set(gl.refsRead)).toEqual(new Set(["abc1234"]));
    expect(c.provenance.windows.every((w) => w.snippetMatch === "exact")).toBe(true);
    expect(c.text).toContain("scanned commit abc1234");
  });

  test("no commit → inferred from branch at scan time", async () => {
    const r = await resolveRevision(fakeGitlab({ commitAt: "def5678" }), "7", { branch: "dev", scannedAt: new Date("2026-10-10T00:00:00Z") });
    expect(r).toMatchObject({ status: "inferred", resolvedSha: "def5678", requestedRef: "dev" });
    const viaIngest = await resolveRevision(fakeGitlab({ commitAt: "def5678" }), "7", { defaultBranch: "main", ingestedAt: new Date() });
    expect(viaIngest.basis).toContain("upper bound");
  });

  test("no commit, no history → branch tip resolved to a sha (unpinned), never a moving ref", async () => {
    const gl = fakeGitlab({ head: "fff0000", files: { fff0000: files() } });
    const c = (await buildCase("f1", { source: gl, loadDetail: async () => detail(), isStale: async () => false }))!;
    expect(c.provenance.revision).toMatchObject({ status: "unpinned", resolvedSha: "fff0000" });
    expect(new Set(gl.refsRead)).toEqual(new Set(["fff0000"]));
    expect(c.text).toContain("not the scanned revision");
  });

  test("no GitLab mapping → snippet-only, nothing fetched", async () => {
    const c = (await buildCase("f1", { source: undefined, loadDetail: async () => detail(), isStale: async () => false }))!;
    expect(c.provenance.revision.status).toBe("snippet-only");
    expect(c.evidenceMode).toBe("snippet-only");
  });
});

describe("conflicting versions, missing files, retrieval limits", () => {
  test("code changed since the scan → window flagged mismatch, and the agents are told", async () => {
    const gl = fakeGitlab({ head: "fff0000", files: { fff0000: files("db.query('SELECT * FROM t WHERE id=?', [id])") } });
    const c = (await buildCase("f1", { source: gl, loadDetail: async () => detail(), isStale: async () => false }))!;
    const sinkWin = c.provenance.windows.find((w) => w.file === "src/db.ts")!;
    expect(sinkWin.snippetMatch).toBe("mismatch");
    expect(c.text).toContain("DIFFERS from the scan-time snippet");
  });

  test("deleted/renamed file → recorded as missing at that revision, not replaced", async () => {
    const gl = fakeGitlab({ files: { abc1234: { "src/api.ts": lines(10) } } });
    const c = (await buildCase("f1", { source: gl, loadDetail: async () => detail({ commit: "abc1234" }), isStale: async () => false }))!;
    expect(c.provenance.missing).toContainEqual({ file: "src/db.ts", reason: "not-found-at-ref", detail: undefined });
    expect(c.text).toContain("Not available at this revision: src/db.ts (not-found-at-ref)");
  });

  test("fetch error is recorded distinctly from a missing file", async () => {
    const gl = fakeGitlab({ files: { abc1234: files() }, errorPaths: ["src/api.ts"] });
    const c = (await buildCase("f1", { source: gl, loadDetail: async () => detail({ commit: "abc1234" }), isStale: async () => false }))!;
    expect(c.provenance.missing).toContainEqual({ file: "src/api.ts", reason: "fetch-error", detail: "HTTP 500" });
  });

  test("build-root path fallback is recorded", async () => {
    const gl = fakeGitlab({ files: { abc1234: { "db.ts": lines(40, { 20: SINK }) } } });
    const d = detail({ commit: "abc1234", flows: [{ nodes: [{ role: "sink", file: "build/db.ts", line: 20, snippet: SINK }] }] });
    const c = (await buildCase("f1", { source: gl, loadDetail: async () => d, isStale: async () => false }))!;
    expect(c.provenance.windows[0]).toMatchObject({ file: "db.ts", pathResolution: "build-root-stripped" });
  });

  test("later (request-more-code) fetches stay on the same revision and are recorded", async () => {
    const gl = fakeGitlab({ files: { abc1234: { ...files(), "src/auth.ts": lines(30) } } });
    const c = (await buildCase("f1", { source: gl, loadDetail: async () => detail({ commit: "abc1234" }), isStale: async () => false }))!;
    const fetch = makeFetcher(gl, c)!;
    expect(await fetch({ file: "src/auth.ts", line: 10 })).not.toBeNull();
    expect(await fetch({ file: "src/gone.ts", line: 1 })).toBeNull();
    expect(c.provenance.windows.map((w) => w.file)).toContain("src/auth.ts");
    expect(c.provenance.missing.map((m) => m.file)).toContain("src/gone.ts");
    expect(new Set(gl.refsRead)).toEqual(new Set(["abc1234"]));
  });

  test("stale finding and human verdict are carried on the case", async () => {
    const c = (await buildCase("f1", { source: undefined, loadDetail: async () => detail({ human: true }), isStale: async () => true }))!;
    expect(c).toMatchObject({ stale: true, hasHumanVerdict: true });
  });
});

describe("multiple traces", () => {
  test("up to 3 traces, one per distinct sink, longest first", () => {
    const t = (sinkLine: number, len: number) => ({ nodes: Array.from({ length: len }, (_, i) => ({ file: "a.ts", line: i === len - 1 ? sinkLine : i + 1 })) });
    const out = selectTraces([t(10, 2), t(10, 5), t(20, 3), t(30, 1), t(40, 4)]);
    expect(out.map((n) => n[n.length - 1]!.line)).toEqual([10, 40, 20]);
  });
  test("all included traces are shown and their nodes ground snippet-only citations", async () => {
    const d = detail({ flows: [
      { nodes: [{ role: "source", file: "a.ts", line: 1 }, { role: "sink", file: "a.ts", line: 9 }] },
      { nodes: [{ role: "sink", file: "b.ts", line: 3 }] },
    ] });
    const c = (await buildCase("f1", { source: undefined, loadDetail: async () => d, isStale: async () => false }))!;
    expect(c.text).toContain("Trace 2:");
    expect(c.traceLocations).toContainEqual({ file: "b.ts", line: 3 });
  });
});

describe("snippet matching", () => {
  const w = "19: const x = 1;\n20:   db.query( sql ,  [id] ) // load the row by its id\n21: }";
  test("reformatting only → exact", () => {
    expect(snippetMatch(w, ["db.query(sql,[id]) // load the row by its id"])).toBe("exact");
  });
  test("a cosmetic edit (comment wording) → fuzzy", () => {
    expect(snippetMatch(w, ["db.query( sql , [id] ) // load the rows by its id"])).toBe("fuzzy");
  });
  test("a semantic change (parameterized / different call) → mismatch", () => {
    expect(snippetMatch(w, ["db.query(sql + id) // load the row by its id"])).toBe("mismatch");
    expect(snippetMatch(w, ["exec(userInput + ' --force')"])).toBe("mismatch");
  });
  test("nothing to compare → n/a", () => {
    expect(snippetMatch(w, [])).toBe("n/a");
    expect(snippetMatch(w, ["x()"])).toBe("n/a");
  });
});
