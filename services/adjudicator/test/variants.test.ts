import { describe, expect, test } from "bun:test";
import { estimateCost, expandStrategies, resolveStrategySpec } from "../src/experiment/variants.ts";
import { runExperiment } from "../src/experiment/runner.ts";
import { db, schema } from "@agentic-security-review/ingestion/db";
import { readBatch } from "@agentic-security-review/ingestion/queries";

describe("strategy variants for the held-out comparison", () => {
  test("S0–S4 aliases resolve to strategies + knobs", () => {
    expect(resolveStrategySpec("S0")).toEqual({ label: "now-blind-neutral", base: "now-blind-neutral", extra: {} });
    expect(resolveStrategySpec("S3")).toEqual({ label: "c1-tiered@gated", base: "c1-tiered", extra: { c1Tier2: "now", c1ClearFloor: "high", c1TraceEscalate: 3 } });
    expect(resolveStrategySpec("S4").extra.c1Tier2).toBe("v1-ledger");
    expect(() => resolveStrategySpec("S9")).toThrow("unknown strategy");
  });
  test("the comparison suite = S0–S4 + d1 control + b0 baseline + v1-ledger, de-duplicated", () => {
    const labels = expandStrategies(["comparison", "S0"]).map((s) => s.label);
    expect(labels).toEqual(["now-blind-neutral", "c1-tiered", "c1-tiered@now", "c1-tiered@gated", "c1-tiered@gated-ledger", "d1-debate-av", "b0-single", "v1-ledger"]);
    expect(expandStrategies(["all"]).map((s) => s.label)).not.toContain("sca-validity");
  });
  test("cost estimate: measured → fallback → flagged as unmeasured", () => {
    const e = estimateCost(expandStrategies(["S0", "S3", "v1-ledger"]), 200, new Map([["now-blind-neutral", { tokens: 7000, ms: 40_000 }]]));
    expect(e.cells).toBe(600);
    expect(e.perStrategy.map((p) => p.source)).toEqual(["reference batch", "illustrative budget", "UNMEASURED — assumed ≈ now-blind-neutral"]);
    expect(e.totalTokens).toBe(7000 * 200 + 18000 * 200 + 12000 * 200);
  });
});

describe("experiment runner with variants (PGlite + offline mock LLM)", () => {
  test("variants are stored under their own labels; --estimate spends nothing", async () => {
    const { repository, finding } = schema;
    const [repo] = await db.insert(repository).values({ pathWithNamespace: "example/variants" }).returning();
    const [f] = await db.insert(finding).values({ repositoryId: repo!.id, fingerprint: "v1", findingClass: "sast", title: "SQL Injection", category: "SQL Injection", normalizedSeverity: "high" }).returning();

    const est = await runExperiment({ batchLabel: "var-est", strategies: ["comparison"], ids: [f!.id], estimate: true }, () => {});
    expect(est.estimate!.cells).toBe(8);
    expect(await readBatch("var-est")).toHaveLength(0);

    await runExperiment({ batchLabel: "var-run", strategies: ["S2", "S3", "b0-single"], ids: [f!.id], concurrency: 1 }, () => {});
    const rows = await readBatch("var-run");
    expect(rows.map((r) => r.strategy).sort()).toEqual(["b0-single", "c1-tiered@gated", "c1-tiered@now"]);
    expect(rows.every((r) => (r.config as any).extra && r.signals)).toBe(true);
    expect((rows.find((r) => r.strategy === "c1-tiered@gated")!.config as any).extra).toMatchObject({ c1ClearFloor: "high", c1Tier2: "now" });
  });
});
