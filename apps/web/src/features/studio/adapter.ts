/** StrategyGraph ⇄ React Flow. Positions are presentation only; templates without them get a dagre layout. */

import type { GraphEdge, GraphNode, NodeKind, Port, StrategyGraph } from "@agentic-security-review/strategy-graph";
import dagre from "@dagrejs/dagre";
import type { Edge, Node } from "@xyflow/react";

export type FlowNode = Node<{ node: GraphNode }, NodeKind>;
export type FlowEdge = Edge<{ port: Port }>;

const W = 220,
  H = 78;

export function layout(nodes: FlowNode[], edges: FlowEdge[]): FlowNode[] {
  const g = new dagre.graphlib.Graph();
  g.setGraph({ rankdir: "TB", nodesep: 48, ranksep: 56 });
  g.setDefaultEdgeLabel(() => ({}));
  for (const n of nodes) g.setNode(n.id, { width: W, height: H });
  for (const e of edges) g.setEdge(e.source, e.target);
  dagre.layout(g);
  return nodes.map((n) => {
    const p = g.node(n.id);
    return { ...n, position: { x: p.x - W / 2, y: p.y - H / 2 } };
  });
}

export function toFlow(graph: StrategyGraph): { nodes: FlowNode[]; edges: FlowEdge[] } {
  const nodes: FlowNode[] = graph.nodes.map((n) => ({
    id: n.id,
    type: n.kind,
    position: n.position ?? { x: 0, y: 0 },
    data: { node: n },
    deletable: n.kind !== "start",
  }));
  const edges: FlowEdge[] = graph.edges.map((e) => toFlowEdge(e));
  const needsLayout = graph.nodes.some((n) => !n.position);
  return { nodes: needsLayout ? layout(nodes, edges) : nodes, edges };
}

export function toFlowEdge(e: GraphEdge): FlowEdge {
  const port = e.sourcePort ?? "next";
  return {
    id: e.id,
    source: e.source,
    target: e.target,
    sourceHandle: port,
    data: { port },
    label: port === "next" ? undefined : port,
    animated: false,
    className: port === "yes" ? "edge-yes" : port === "no" ? "edge-no" : undefined,
  };
}

export function fromFlow(nodes: FlowNode[], edges: FlowEdge[]): StrategyGraph {
  return {
    schemaVersion: 1,
    nodes: nodes.map((n) => ({ ...n.data.node, id: n.id, position: { x: Math.round(n.position.x), y: Math.round(n.position.y) } })),
    edges: edges.map((e) => ({
      id: e.id,
      source: e.source,
      target: e.target,
      ...(e.data?.port && e.data.port !== "next" ? { sourcePort: e.data.port } : {}),
    })),
  };
}

let seq = 0;
export const newId = (prefix: string) => `${prefix}-${Date.now().toString(36)}${(seq++).toString(36)}`;
