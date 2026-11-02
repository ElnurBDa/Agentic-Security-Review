import { describe, expect, test } from "bun:test";
import { fixedVersionFrom, parsePurl, priorityOf, readManifest, validityOf, type PackageRef } from "../src/sca/manifests.ts";
import { buildCase } from "../src/evidence.ts";
import { productionWrite, runCore } from "../src/core/runner.ts";
import type { FileResult, SourceClient } from "../src/provenance.ts";
import { scriptedCtx } from "./helpers.ts";

const npm = (name: string, version?: string): PackageRef => ({ ecosystem: "npm", name, version });

describe("package coordinates", () => {
  test.each([
    ["pkg:npm/%40babel/core@7.0.0", { ecosystem: "npm", name: "@babel/core", version: "7.0.0" }],
    ["pkg:maven/org.apache.commons/commons-text@1.9", { ecosystem: "maven", group: "org.apache.commons", name: "commons-text", version: "1.9" }],
    ["pkg:pypi/pyyaml@5.3", { ecosystem: "pypi", name: "pyyaml", version: "5.3" }],
    ["pkg:golang/golang.org/x/net@v0.7.0", { ecosystem: "golang", name: "golang.org/x/net", version: "v0.7.0" }],
  ])("%s", (purl, want) => expect(parsePurl(purl)).toEqual(want as any));
  test("unknown ecosystems are not guessed", () => expect(parsePurl("pkg:cargo/serde@1")).toBeUndefined());
});

describe("manifest / lockfile reading", () => {
  test("package.json: runtime vs devDependencies", () => {
    const pj = JSON.stringify({ dependencies: { lodash: "^4.17.0" }, devDependencies: { jest: "29" } }, null, 2);
    expect(readManifest("package.json", pj, npm("lodash"))).toMatchObject({ declared: true, scope: "runtime", kind: "manifest" });
    expect(readManifest("package.json", pj, npm("jest"))).toMatchObject({ declared: true, scope: "dev" });
    expect(readManifest("package.json", pj, npm("axios"))).toMatchObject({ declared: false, parsed: true });
  });
  test("package-lock.json: transitive dep found, dev flag respected", () => {
    const lock = JSON.stringify({ packages: { "node_modules/minimist": { version: "1.2.5", dev: true }, "node_modules/a/node_modules/qs": { version: "6.5.2" } } }, null, 2);
    expect(readManifest("package-lock.json", lock, npm("minimist"))).toMatchObject({ kind: "lock", declared: true, scope: "dev", versions: ["1.2.5"] });
    expect(readManifest("package-lock.json", lock, npm("qs"))).toMatchObject({ declared: true, scope: "runtime" });
  });
  test("pom.xml scope, requirements-dev.txt, poetry.lock category, go.mod, csproj", () => {
    const pom = "<dependencies><dependency><groupId>junit</groupId><artifactId>junit</artifactId><version>4.12</version><scope>test</scope></dependency></dependencies>";
    expect(readManifest("pom.xml", pom, { ecosystem: "maven", group: "junit", name: "junit" })).toMatchObject({ scope: "test", versions: ["4.12"] });
    expect(readManifest("requirements-dev.txt", "pytest==7.0\n", { ecosystem: "pypi", name: "pytest" })).toMatchObject({ declared: true, scope: "dev" });
    const poetry = '[[package]]\nname = "PyYAML"\nversion = "5.3"\ncategory = "main"\n';
    expect(readManifest("poetry.lock", poetry, { ecosystem: "pypi", name: "pyyaml" })).toMatchObject({ kind: "lock", scope: "runtime", versions: ["5.3"] });
    expect(readManifest("go.mod", "require golang.org/x/net v0.7.0 // indirect\n", { ecosystem: "golang", name: "golang.org/x/net" })).toMatchObject({ declared: true, versions: ["v0.7.0"] });
    expect(readManifest("App.csproj", '<PackageReference Include="Newtonsoft.Json" Version="12.0.1" />', { ecosystem: "nuget", name: "Newtonsoft.Json" })).toMatchObject({ scope: "runtime", versions: ["12.0.1"] });
  });
  test("an unreadable file proves nothing", () => {
    expect(readManifest("package-lock.json", "{not json", npm("x"))).toMatchObject({ parsed: false, declared: false });
  });
});

describe("scanner validity — conservative", () => {
  const f = (o: any) => ({ path: "p", kind: "manifest", declared: false, scope: "unknown", versions: [], parsed: true, ...o });
  test("runtime anywhere → present-runtime; only dev/test → present-dev-only", () => {
    expect(validityOf([f({ declared: true, scope: "dev" }), f({ declared: true, scope: "runtime" })]).validity).toBe("present-runtime");
    expect(validityOf([f({ declared: true, scope: "test" })]).validity).toBe("present-dev-only");
  });
  test("not-present ONLY when a lockfile was read and nothing lists it", () => {
    expect(validityOf([f({}), f({ kind: "lock" })]).validity).toBe("not-present");
    expect(validityOf([f({})]).validity).toBe("unknown");                              // could be transitive
    expect(validityOf([f({ kind: "lock", parsed: false })]).validity).toBe("unknown"); // unreadable lock
    expect(validityOf([]).validity).toBe("unknown");
  });
  test("priority is separate from validity/exploitability", () => {
    expect(priorityOf({ cvss: 9.8, validity: "present-runtime", exploitability: "unknown" })).toBe("P1");
    expect(priorityOf({ cvss: 7.5, validity: "present-dev-only", exploitability: "unknown" })).toBe("P3");
    expect(priorityOf({ cvss: 5, validity: "present-runtime", exploitability: "reachable" })).toBe("P2");
    expect(priorityOf({ cvss: 9.8, validity: "not-present", exploitability: "unknown" })).toBe("n/a");
  });
  test("fixed version from a Trivy-style message", () => {
    expect(fixedVersionFrom(["Package: qs\nInstalled Version: 6.5.2\nFixed Version: 6.5.3\n"])).toBe("6.5.3");
  });
});

// ── end-to-end: buildCase(SCA) → sca-validity → production guard ──────────────
function fakeRepo(files: Record<string, string>, search: { path: string; line: number }[] = []): SourceClient {
  return {
    async file(_p, path): Promise<FileResult> { const c = files[path]; return c == null ? { status: "missing" } : { status: "ok", content: c, commitId: "abc1234" }; },
    async commitAt() { return null; }, async branchHead() { return null; },
    async tree() { return Object.keys(files); },
    async searchBlobs() { return search; },
  };
}
const scaDetail = {
  id: "s1", title: "CVE-2022-24999 in qs@6.5.2", category: "Vulnerable Dependency", normalizedSeverity: "high", findingClass: "sca", repositoryId: "r1",
  primaryLocation: { purl: "pkg:npm/qs@6.5.2", packageName: "qs", version: "6.5.2", ecosystem: "npm" },
  repository: { defaultBranch: "main", metadata: { gitlabProjectId: 7 } }, verdicts: [],
  observations: [{
    observedAt: "2026-10-10T00:00:00Z", tool: { key: "sonatype-iq" }, message: "Fixed Version: 6.5.3",
    scan: { commitSha: "abc1234" }, raw: { dependency: { directDependency: false } },
    vulnerability: { externalId: "CVE-2022-24999", cvssScore: 7.5, cwe: ["CWE-1321"], summary: "qs prototype pollution" },
  }],
};
const build = (files: Record<string, string>, search: { path: string; line: number }[] = []) =>
  buildCase("s1", { source: fakeRepo(files, search), loadDetail: async () => scaDetail, isStale: async () => false });
const LOCK_WITH = JSON.stringify({ packages: { "node_modules/qs": { version: "6.5.2" } } }, null, 2);
const LOCK_WITHOUT = JSON.stringify({ packages: { "node_modules/express": { version: "4.18.2" } } }, null, 2);
const PKG = JSON.stringify({ dependencies: { express: "^4.18.2" } }, null, 2);
const SERVER = "import qs from 'qs';\nexport const parse = (req) => qs.parse(req.url.split('?')[1]);\n";

describe("SCA evidence path", () => {
  test("facts: package, CVE, fixed version, transitive, validity from the lockfile", async () => {
    const c = (await build({ "package.json": PKG, "package-lock.json": LOCK_WITH, "src/server.ts": SERVER }, [{ path: "src/server.ts", line: 2 }]))!;
    expect(c.sca).toMatchObject({ cve: "CVE-2022-24999", cvss: 7.5, fixedVersion: "6.5.3", direct: false, validity: "present-runtime", usageSearched: true });
    expect(c.text).toContain("Scanner validity (computed from manifests/lockfiles): present-runtime");
    expect(c.windows.map((w) => w.file)).toEqual(expect.arrayContaining(["package-lock.json", "src/server.ts"]));
  });

  test("present + usage shown reachable → TP, with facets kept separate", async () => {
    const c = (await build({ "package.json": PKG, "package-lock.json": LOCK_WITH, "src/server.ts": SERVER }, [{ path: "src/server.ts", line: 2 }]))!;
    const { ctx } = scriptedCtx({ classifier: { exploitability: "reachable", confidence: 0.8, citations: [{ file: "src/server.ts", line: 2 }], reasoning: "qs.parse on the request query" } }, { case: c });
    const sv = await runCore("sca-validity", ctx);
    expect(sv).toMatchObject({ outcome: "supported_tp", signals: { sca: { validity: "present-runtime", exploitability: "reachable", priority: "P1" } } });
  });

  test("SCA CVE without proven reachability → inconclusive, priority still computed (never closed)", async () => {
    const c = (await build({ "package.json": PKG, "package-lock.json": LOCK_WITH }, []))!;
    const sv = await runCore("sca-validity", scriptedCtx({}, { case: c }).ctx); // no usage → no model call
    expect(sv).toMatchObject({ outcome: "inconclusive", signals: { sca: { validity: "present-runtime", exploitability: "unknown", priority: "P2" } } });
  });

  test("model says not-reachable-proven → still inconclusive (accepted-risk candidate for a human)", async () => {
    const c = (await build({ "package-lock.json": LOCK_WITH, "src/server.ts": SERVER }, [{ path: "src/server.ts", line: 2 }]))!;
    const { ctx } = scriptedCtx({ classifier: { exploitability: "not-reachable-proven", confidence: 0.9, citations: [{ file: "src/server.ts", line: 1 }], reasoning: "x" } }, { case: c });
    const sv = await runCore("sca-validity", ctx);
    expect(sv.outcome).toBe("inconclusive");
    expect(sv.reasoning).toContain("accepted-risk candidate");
  });

  test("lockfile read and the package is absent → FP (scanner wrong), grounded on the lockfile", async () => {
    const c = (await build({ "package.json": PKG, "package-lock.json": LOCK_WITHOUT }))!;
    expect(c.sca!.validity).toBe("not-present");
    const sv = await runCore("sca-validity", scriptedCtx({}, { case: c }).ctx);
    expect(sv).toMatchObject({ outcome: "refuted_fp", signals: { sca: { validity: "not-present", priority: "n/a" } } });
    expect(sv.citations[0]).toMatchObject({ file: "package-lock.json" });
  });

  test("no lockfile → cannot rule out a transitive dep → never not-present", async () => {
    const c = (await build({ "package.json": PKG }))!;
    expect(c.sca!.validity).toBe("unknown");
  });

  test("production: an SCA 'FP' from any strategy without validity=not-present is not committed", () => {
    const c = { hasHumanVerdict: false, evidenceMode: "fetched" as const, stale: false, findingClass: "sca",
      provenance: { revision: { status: "pinned" as const, requestedRef: "abc1234", resolvedSha: "abc1234", basis: "" }, windows: [{ file: "package.json", fromLine: 1, toLine: 5, pathResolution: "exact" as const, snippetMatch: "n/a" as const }], missing: [], traces: 0 } };
    const fp = { outcome: "refuted_fp" as const, escalateHuman: false, reasoning: "no usage found", citations: [{ file: "package.json", line: 2 }] };
    expect(productionWrite({ ...fp, signals: {} }, c)).toMatchObject({ outcome: "inconclusive", reasoning: expect.stringContaining("never closes a CVE") });
    expect(productionWrite({ ...fp, signals: { sca: { validity: "not-present" } } }, c)).toMatchObject({ outcome: "refuted_fp" });
  });
});

describe("default strategy routing", () => {
  test("auto → sca-validity for SCA, now-blind-neutral otherwise; explicit keys untouched", async () => {
    const { resolveStrategyKey } = await import("../src/core/runner.ts");
    expect(resolveStrategyKey("auto", { findingClass: "sca" })).toBe("sca-validity");
    expect(resolveStrategyKey("auto", { findingClass: "sast" })).toBe("now-blind-neutral");
    expect(resolveStrategyKey("b0-single", { findingClass: "sca" })).toBe("b0-single");
  });
});
