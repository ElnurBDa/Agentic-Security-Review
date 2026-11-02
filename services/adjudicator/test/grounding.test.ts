import { describe, expect, test } from "bun:test";
import { groundedCitations, runCore, SNIPPET_LINE_TOLERANCE } from "../src/core/runner.ts";
import { normalizeCitations } from "../src/core/steps.ts";
import { makeCase, scriptedCtx, verdict } from "./helpers.ts";

const at = (file: string, line?: number) => ({ file, line });

describe("citation grounding — fetched source", () => {
  const ctx = scriptedCtx({}).ctx; // delivered window: src/db.ts 8-32

  test("a line inside a delivered window grounds", () => {
    expect(groundedCitations([at("src/db.ts", 20)], ctx)).toHaveLength(1);
  });
  test("a line outside every delivered window does not", () => {
    expect(groundedCitations([at("src/db.ts", 90)], ctx)).toHaveLength(0);
  });
  test("a citation without a line does not (was accepted before)", () => {
    expect(groundedCitations([at("src/db.ts")], ctx)).toHaveLength(0);
  });
  test("a file never delivered does not", () => {
    expect(groundedCitations([at("src/other.ts", 20)], ctx)).toHaveLength(0);
  });
  test("paths are normalized the same way as delivered windows", () => {
    expect(groundedCitations([at("./src\\db.ts", 9)], ctx)).toHaveLength(1);
  });
});

describe("citation grounding — snippet-only (no source fetched)", () => {
  const ctx = scriptedCtx({}, { case: makeCase({ windows: [], evidenceMode: "snippet-only" }) }).ctx;

  test("a line next to a stored trace node grounds", () => {
    expect(groundedCitations([at("src/api.ts", 5 + SNIPPET_LINE_TOLERANCE)], ctx)).toHaveLength(1);
  });
  test("any other line in the sink file does NOT (was accepted before)", () => {
    expect(groundedCitations([at("src/db.ts", 200)], ctx)).toHaveLength(0);
  });
});

describe("runner downgrades ungrounded TP/FP to inconclusive", () => {
  test("missing citation → inconclusive", async () => {
    const { ctx } = scriptedCtx({ classifier: verdict("refuted_fp", []) });
    expect((await runCore("b0-single", ctx)).outcome).toBe("inconclusive");
  });
  test("invalid (out-of-window) citation → inconclusive; only grounded citations persist", async () => {
    const { ctx } = scriptedCtx({ classifier: verdict("supported_tp", [at("src/db.ts", 500)]) });
    expect((await runCore("b0-single", ctx)).outcome).toBe("inconclusive");
    const ok = scriptedCtx({ classifier: verdict("supported_tp", [at("src/db.ts", 500), at("src/db.ts", 20)]) }).ctx;
    const sv = await runCore("b0-single", ok);
    expect(sv.outcome).toBe("supported_tp");
    expect(sv.citations).toEqual([{ file: "src/db.ts", line: 20, note: undefined }]);
  });
});

describe("A.H citation format (b2 returned 0 TP on every model)", () => {
  test("string 'file:line' citations are parsed; prose strings are dropped", () => {
    const r = normalizeCitations([
      "src/db.ts:20",
      "Simpfy.Web/Configurations/MiddlewareConfig.cs:33  UseForwardedHeaders(app) : Assigned middleware",
      "C:\\build\\src\\db.ts:21",
      "it matters when Kestrel terminates TLS itself.",
      { file: "src/db.ts", line: "22" },
    ]);
    expect(r.repaired).toBe(3);
    expect(r.citations.map((c) => `${c.file}:${c.line}`)).toEqual([
      "src/db.ts:20", "Simpfy.Web/Configurations/MiddlewareConfig.cs:33", "C:\\build\\src\\db.ts:21", "src/db.ts:22",
    ]);
  });

  test("b2-ah-only with string citations now grounds instead of always going inconclusive", async () => {
    const { ctx, tb } = scriptedCtx({ ah: { argument: "taint reaches the query", citations: ["src/db.ts:20"], confidence: 0.8 } });
    const sv = await runCore("b2-ah-only", ctx);
    expect(sv.outcome).toBe("supported_tp");
    expect(tb.toJSON().notes.some((n) => n.label.startsWith("citation-repaired"))).toBe(true);
  });
});
