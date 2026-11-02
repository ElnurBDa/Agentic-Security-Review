import { describe, expect, test } from "bun:test";
import {
  BUILTIN_STRATEGIES, GRAPH_LIMITS, emptyGraph, linear, templateOf, validateGraph, type StrategyGraph,
} from "../src/index.ts";

const errors = (g: unknown) => validateGraph(g).issues.filter((i) => i.level === "error").map((i) => i.code);

describe("built-in templates", () => {
  for (const b of BUILTIN_STRATEGIES) {
    test(`${b.key} template is valid and within its cost profile`, () => {
      const r = validateGraph(b.template);
      expect(r.issues.filter((i) => i.level === "error")).toEqual([]);
      expect(r.ok).toBe(true);
      expect(r.estimate!.calls.max).toBeLessThanOrEqual(GRAPH_LIMITS.maxCalls);
      expect(r.estimate!.calls.min).toBeGreaterThanOrEqual(b.profile.calls.min);
      expect(r.estimate!.calls.max).toBeLessThanOrEqual(b.profile.calls.max);
    });
  }
  test("c1 has two paths: tier-1 clear (1 call) or escalation (1 + 2×2 + 1 calls)", () => {
    const r = validateGraph(templateOf("c1-tiered"));
    expect(r.estimate!.paths).toBe(2);
    expect(r.estimate!.calls.min).toBe(1);
    expect(r.estimate!.calls.max).toBe(6);
    expect(r.estimate!.roles).toEqual(["classifier", "av-anti", "ah", "judge"]);
  });
  test("e1 = 2 debate rounds × 2 + 3 judges", () => {
    expect(validateGraph(templateOf("e1-panel")).estimate!.calls).toEqual({ min: 7, max: 7, typical: 7 });
  });
  test("templateOf returns an independent copy", () => {
    const a = templateOf("b0-single")!; a.nodes.pop();
    expect(templateOf("b0-single")!.nodes.length).toBe(3);
  });
});

describe("validation errors", () => {
  test("empty graph is valid", () => expect(validateGraph(emptyGraph()).ok).toBe(true));
  test("non-object", () => expect(errors(null)).toContain("graph.shape"));
  test("wrong schema version", () => expect(errors({ ...emptyGraph(), schemaVersion: 2 })).toContain("graph.version"));
  test("no verdict", () => {
    const g: StrategyGraph = { schemaVersion: 1, nodes: [{ id: "start", kind: "start" }, { id: "c", kind: "classify" }], edges: [{ id: "e", source: "start", target: "c" }] };
    expect(errors(g)).toEqual(expect.arrayContaining(["graph.verdict", "node.unconnected"]));
  });
  test("two starts", () => {
    const g = emptyGraph(); g.nodes.push({ id: "start2", kind: "start" }); g.edges.push({ id: "e9", source: "start2", target: "verdict" });
    expect(errors(g)).toContain("graph.start");
  });
  test("cycle", () => {
    const g = linear([{ kind: "assess" }, { kind: "argue" }]);
    g.edges = g.edges.filter((e) => e.source !== "s2");
    g.edges.push({ id: "back", source: "s2", target: "s1" });
    expect(errors(g)).toContain("graph.cycle");
  });
  test("gate needs both branches", () => {
    const g = templateOf("c1-tiered")!; g.edges = g.edges.filter((e) => e.sourcePort !== "no");
    expect(errors(g)).toContain("node.unconnected");
  });
  test("a single path: no fan-out", () => {
    const g = emptyGraph(); g.nodes.push({ id: "v2", kind: "verdict" }); g.edges.push({ id: "e3", source: "classify", target: "v2" });
    expect(errors(g)).toContain("node.fanout");
  });
  test("wrong port", () => {
    const g = emptyGraph(); g.edges[1]!.sourcePort = "yes";
    expect(errors(g)).toContain("edge.port");
  });
  test("unknown and out-of-range params", () => {
    const g = linear([{ kind: "debate", params: { rounds: 99 } }, { kind: "judge", params: { label: "x", nope: 1 } as never }]);
    expect(errors(g)).toEqual(expect.arrayContaining(["param.invalid", "param.unknown"]));
  });
  test("builtin must name a known strategy (no recursion into graphs)", () => {
    expect(errors(linear([{ kind: "builtin", params: { strategy: "graph:mine" } }]))).toContain("param.invalid");
  });
  test("call budget", () => {
    const g = linear([{ kind: "builtin", params: { strategy: "e3-self-consistency", samples: 4 } }]);
    expect(errors(g)).toContain("cost.calls");
  });
});

describe("warnings", () => {
  test("judge without an exchange", () => {
    const w = validateGraph(linear([{ kind: "judge" }])).issues.map((i) => i.code);
    expect(w).toContain("path.empty-exchange");
  });
  test("verdict without a decision", () => {
    expect(validateGraph(linear([{ kind: "argue" }])).issues.map((i) => i.code)).toContain("path.no-decision");
  });
  test("unreachable node", () => {
    const g = emptyGraph(); g.nodes.push({ id: "lonely", kind: "verdict" });
    const r = validateGraph(g);
    expect(r.ok).toBe(true);
    expect(r.issues.map((i) => i.code)).toContain("node.orphan");
  });
});
