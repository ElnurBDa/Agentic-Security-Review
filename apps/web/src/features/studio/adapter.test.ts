import { BUILTIN_STRATEGIES, validateGraph } from "@agentic-security-review/strategy-graph";
import { describe, expect, test } from "vitest";
import { fromFlow, toFlow } from "./adapter";

describe("StrategyGraph ⇄ React Flow", () => {
  test.each(BUILTIN_STRATEGIES.map((b) => [b.key, b.template] as const))(
    "%s survives a round trip (structure intact, positions laid out)",
    (_k, g) => {
      const { nodes, edges } = toFlow(g);
      expect(nodes.every((n) => Number.isFinite(n.position.x) && Number.isFinite(n.position.y))).toBe(true);
      const back = fromFlow(nodes, edges);
      const strip = (x: typeof g) => ({
        nodes: x.nodes.map(({ position: _p, ...n }) => n),
        edges: x.edges.map((e) => ({ ...e, sourcePort: e.sourcePort ?? "next" })),
      });
      expect(strip(back)).toEqual(strip(g));
      expect(validateGraph(back).ok).toBe(true);
    },
  );
  test("gate ports become handles and labels", () => {
    const c1 = BUILTIN_STRATEGIES.find((b) => b.key === "c1-tiered")!.template;
    const { edges } = toFlow(c1);
    expect(
      edges
        .filter((e) => e.sourceHandle === "yes" || e.sourceHandle === "no")
        .map((e) => e.label)
        .sort(),
    ).toEqual(["no", "yes"]);
  });
});
