/**
 * Composed strategies (design rule): parity with the hand-written modules + the runtime-registration seam.
 *
 * Parity: every `exact` template from @agentic-security-review/strategy-graph, compiled, must make the SAME
 * model calls (role, label, prompt) and return the SAME outcome / confidence / citations /
 * reasoning as its module — under several scripted behaviours that drive every branch.
 */
import { describe, expect, test } from "bun:test";
import { BUILTIN_STRATEGIES, linear, templateOf } from "@agentic-security-review/strategy-graph";
import { compileGraph, registerComposedStrategy, registeredComposedKeys, syncComposedStrategies, unregisterComposedStrategy } from "../src/composer/index.ts";
import { ALL_KEYS, STRATEGIES, getStrategy, listStrategies } from "../src/strategies/index.ts";
import { runCore } from "../src/core/runner.ts";
import { scriptedCtx, stance, verdict, type Script } from "./helpers.ts";

const arg = (confidence: number) => ({ argument: `A.H says exploitable (${confidence})`, citations: [{ file: "src/db.ts", line: 20 }], confidence });

/** Behaviours chosen to hit both sides of every gate / convergence / vote. */
const SCRIPTS: Record<string, Script> = {
  "all-tp": { classifier: verdict("supported_tp"), triage: verdict("supported_tp"), av: stance("supported"), "av-anti": stance("supported"), ah: arg(0.8), judge: verdict("supported_tp") },
  "clear-fp": { classifier: verdict("refuted_fp", undefined, 0.95), triage: verdict("refuted_fp"), av: stance("contradicted", undefined, 0.8), "av-anti": stance("contradicted", undefined, 0.85), ah: arg(0.4), judge: verdict("refuted_fp", undefined, 0.7) },
  "contested": {
    classifier: verdict("refuted_fp", undefined, 0.6), triage: verdict("inconclusive"),
    av: [stance("unresolved", [], 0.4), stance("supported", undefined, 0.7), stance("contradicted"), stance("supported")],
    "av-anti": [stance("contradicted"), stance("supported", undefined, 0.6), stance("contradicted", undefined, 0.3)],
    ah: [arg(0.9), arg(0.5), arg(0.7)],
    judge: [verdict("supported_tp", undefined, 0.6), verdict("refuted_fp"), verdict("inconclusive"), verdict("supported_tp")],
  },
  "garbage": { classifier: "not json", triage: "{oops", av: "???", "av-anti": stance("hardening"), ah: "<think>…</think> no object", judge: verdict("hardening") },
};

const strip = (t: { role: string; label: string; input: string }[]) => t.map((s) => ({ role: s.role, label: s.label, input: s.input }));

async function runBoth(key: string, script: Script) {
  const a = scriptedCtx(script, { caps: { maxCalls: 60 } });
  const b = scriptedCtx(script, { caps: { maxCalls: 60 } });
  const compiled = compileGraph({ key: `graph:parity-${key}`, title: key, version: 1, graph: templateOf(key)! });
  const run = async (f: () => Promise<any>) => { try { return { ok: true as const, r: await f() }; } catch (e) { return { ok: false as const, e: (e as Error).message }; } };
  return {
    module: await run(() => getStrategy(key).run(a.ctx)), composed: await run(() => compiled.run(b.ctx)),
    callsA: strip(a.ctx.transcript as never), callsB: strip(b.ctx.transcript as never),
  };
}

describe("parity: exact templates ≡ hand-written modules", () => {
  for (const b of BUILTIN_STRATEGIES.filter((x) => x.exact && x.key !== "sca-validity")) {
    for (const [name, script] of Object.entries(SCRIPTS)) {
      test(`${b.key} · ${name}`, async () => {
        const r = await runBoth(b.key, script);
        expect(r.composed.ok).toBe(r.module.ok);
        if (!r.module.ok || !r.composed.ok) { expect(r.composed).toEqual(r.module); return; }
        const pick = (x: any) => ({ outcome: x.outcome, confidence: x.confidence, citations: x.citations, reasoning: x.reasoning });
        expect(pick(r.composed.r)).toEqual(pick(r.module.r));
        expect(r.callsB).toEqual(r.callsA);
        expect(r.composed.r.signals.composed.path.at(-1)).toMatch(/verdict|cleared/);
      });
    }
  }
});

describe("composed strategies run through the frozen SafetyRunner", () => {
  test("ungrounded TP from a composed graph is downgraded exactly like a built-in", async () => {
    const key = "graph:test-ungrounded";
    registerComposedStrategy({ key, title: "t", version: 1, graph: linear([{ kind: "classify" }]) });
    try {
      const { ctx } = scriptedCtx({ classifier: verdict("supported_tp", [{ file: "elsewhere.ts", line: 3 }]) });
      const sv = await runCore(key, ctx);
      expect(sv.outcome).toBe("inconclusive");
      expect(sv.strategy).toBe(key);
    } finally { unregisterComposedStrategy(key); }
  });
  test("critical TP still escalates to a human", async () => {
    const key = "graph:test-critical";
    registerComposedStrategy({ key, title: "t", version: 1, graph: linear([{ kind: "classify" }]) });
    try {
      const { ctx } = scriptedCtx({ classifier: verdict("supported_tp") }, { case: { ...(await import("./helpers.ts")).makeCase({ severity: "critical" }) } });
      const sv = await runCore(key, ctx);
      expect(sv.outcome).toBe("supported_tp");
      expect(sv.escalateHuman).toBe(true);
    } finally { unregisterComposedStrategy(key); }
  });
  test("graph caps widen to the graph's own worst case only", () => {
    const s = compileGraph({ key: "graph:big", title: "big", version: 1, graph: linear([{ kind: "builtin", params: { strategy: "e1-panel", samples: 4 } }]) });
    expect(s.meta.caps!.maxCalls).toBe(28);
    expect(compileGraph({ key: "graph:small", title: "s", version: 1, graph: linear([{ kind: "classify" }]) }).meta.caps!.maxCalls).toBe(24);
  });
  test("invalid graphs do not compile", () => {
    expect(() => compileGraph({ key: "graph:bad", title: "b", version: 1, graph: { schemaVersion: 1, nodes: [], edges: [] } })).toThrow(/invalid strategy graph/);
    expect(() => compileGraph({ key: "c1-tiered", title: "x", version: 1, graph: linear([{ kind: "classify" }]) })).toThrow(/graph:/);
  });
});

describe("registration seam (frozen registry untouched)", () => {
  test("built-ins keep identity; ALL_KEYS and listStrategies stay built-in only", () => {
    const before = Object.fromEntries(ALL_KEYS.map((k) => [k, STRATEGIES[k]]));
    const listed = listStrategies().length;
    registerComposedStrategy({ key: "graph:seam", title: "seam", version: 1, graph: linear([{ kind: "classify" }]) });
    try {
      for (const k of ALL_KEYS) expect(STRATEGIES[k]).toBe(before[k]!);
      expect(ALL_KEYS.some((k) => k.startsWith("graph:"))).toBe(false);
      expect(listStrategies().length).toBe(listed);
      expect(getStrategy("graph:seam").meta.title).toBe("seam");
      expect(registeredComposedKeys()).toContain("graph:seam");
    } finally { unregisterComposedStrategy("graph:seam"); }
    expect(() => getStrategy("graph:seam")).toThrow(/unknown strategy/);
  });
  test("a built-in key can never be registered or removed", () => {
    expect(() => registerComposedStrategy({ key: "now-blind-neutral", title: "x", version: 1, graph: linear([{ kind: "classify" }]) })).toThrow(/refusing/);
    expect(() => unregisterComposedStrategy("b0-single")).toThrow(/refusing/);
  });
  test("sync replaces the composed set and reports failures", () => {
    const r1 = syncComposedStrategies([{ key: "graph:a", title: "a", version: 1, graph: linear([{ kind: "classify" }]) }, { key: "graph:broken", title: "b", version: 1, graph: { schemaVersion: 1, nodes: [], edges: [] } }]);
    expect(r1.registered).toEqual(["graph:a"]);
    expect(r1.failed.map((f) => f.key)).toEqual(["graph:broken"]);
    const r2 = syncComposedStrategies([]);
    expect(r2.removed).toEqual(["graph:a"]);
    expect(registeredComposedKeys()).toEqual([]);
  });
});

test("the strategy-graph catalog matches the registry (roles + keys)", () => {
  expect([...BUILTIN_STRATEGIES.map((b) => b.key)].sort()).toEqual([...ALL_KEYS].sort());
  for (const b of BUILTIN_STRATEGIES) {
    const meta = getStrategy(b.key).meta;
    for (const r of b.roles) expect(meta.roles).toContain(r);
  }
});
