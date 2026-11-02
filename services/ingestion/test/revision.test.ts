import { describe, expect, test } from "bun:test";
import { withRevision } from "../src/pipeline/revision.ts";
import type { ParsedScan } from "../src/adapters/types.ts";

const ps: ParsedScan = {
  repository: { source: "gitlab", pathWithNamespace: "example/apps/x" },
  scan: { toolKey: "semgrep", scanType: "sast", ingestionSource: "file" },
  observations: [],
};

describe("withRevision (CI ?commit=&branch=)", () => {
  test("records the scanned commit and branch", () => {
    const sha = "8a82f7e0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6";
    expect(withRevision(ps, { commit: sha, branch: "dev" }).scan).toMatchObject({ commitSha: sha, branch: "dev" });
  });
  test("absent / empty values leave the scan unpinned", () => {
    expect(withRevision(ps, { commit: "", branch: undefined }).scan.commitSha).toBeUndefined();
  });
  test("a malformed commit is rejected, not stored", () => {
    expect(() => withRevision(ps, { commit: "main" })).toThrow("hex git SHA");
    expect(() => withRevision(ps, { commit: "$CI_COMMIT_SHA" })).toThrow();
  });
});
