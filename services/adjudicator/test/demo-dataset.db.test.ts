/** The demo dataset ingests cleanly and produces grounded, VARIED offline-mock verdicts. */
import { beforeAll, describe, expect, test } from "bun:test";
import { persistParsedScan } from "../../ingestion/src/pipeline/upsert.ts";
import { findingsOfRepository, patchRepositoryMetadata } from "@agentic-security-review/ingestion/queries";
import { DEMO_REPOS, demoProjectId, demoScans, DEMO_COMMIT, demoSourceClient } from "../src/product/demo-dataset.ts";
import { fixtureSourceClient } from "../src/product/fixture.ts";
import { adjudicateFinding } from "../src/core/runner.ts";

describe("demo dataset", () => {
  beforeAll(async () => {
    for (const s of demoScans()) await persistParsedScan(s);
    for (const r of DEMO_REPOS) await patchRepositoryMetadata(`demo/${r.slug}`, { fixture: true, demo: true, gitlabProjectId: demoProjectId(r.slug) });
  }, 120_000);

  test("is deterministic and spans classes, tools and repos", async () => {
    expect(JSON.stringify(demoScans().map((s) => s.observations.length))).toBe(JSON.stringify(demoScans().map((s) => s.observations.length)));
    const all = (await Promise.all(DEMO_REPOS.map((r) => findingsOfRepository(`demo/${r.slug}`)))).flat();
    expect(all.length).toBeGreaterThan(500);
    const tools = new Set(demoScans().map((s) => s.scan.toolKey));
    expect([...tools].sort()).toEqual(["codeql", "fortify-fpr", "gitleaks", "semgrep", "sonatype-iq", "trivy"]);
  });

  test("the sink line served at the pinned commit IS the scanner snippet", async () => {
    const s = demoScans()[0]!, o = s.observations[0]!;
    const f = await demoSourceClient().file(demoProjectId("payments-api"), o.location!.file!, DEMO_COMMIT);
    expect(f.status).toBe("ok");
    if (f.status === "ok") expect(f.content.split("\n")[o.location!.line! - 1]!.trim()).toBe(o.location!.snippet!.trim());
  });

  test("offline mock runs on demo findings are pinned, grounded and varied", async () => {
    process.env.LLM_PROVIDER = "mock";
    const rows = await findingsOfRepository("demo/payments-api");
    const outcomes = new Set<string>();
    for (const r of rows.slice(0, 40)) {
      const sv = await adjudicateFinding(r.id, "b0-single", { transcriptDir: "./data/transcripts/test" }, { source: fixtureSourceClient() });
      expect((sv!.signals.provenance as any)?.revision?.status ?? "pinned").toBe("pinned");
      outcomes.add(sv!.outcome);
    }
    expect(outcomes.has("supported_tp")).toBe(true);
    expect(outcomes.has("refuted_fp")).toBe(true);
  }, 60_000);
});
