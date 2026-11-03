/**
 * Structural + semantic validation of a strategy graph, and a per-finding cost estimate.
 *
 * Errors make a graph unrunnable (the server refuses to save it as runnable or execute it);
 * warnings are shown in the studio but do not block. The server re-validates every graph it
 * stores or executes — the browser copy is for instant feedback only.
 */
import { AGENT_OUTCOMES, AGENT_ROLES, type AgentRole, SEVERITIES } from "@agentic-security-review/domain";
import { BUILTIN_BY_KEY } from "./builtins.ts";
import { DEFAULT_RUN_DEFAULTS, NODE_KINDS_CATALOG, type RunDefaults } from "./catalog.ts";
import {
  type CallRange,
  GRAPH_SCHEMA_VERSION,
  type GraphEdge,
  type GraphIssue,
  type GraphNode,
  NODE_KINDS,
  type NodeKind,
  type StrategyGraph,
  type ValidationResult,
} from "./types.ts";

export const GRAPH_LIMITS = {
  maxNodes: 40,
  maxEdges: 60,
  /** The widest built-in cap (E3 = 60 calls); a composed strategy may not exceed it. */
  maxCalls: 60,
  /** Distinct start→verdict paths a graph may have (keeps estimation and review tractable). */
  maxPaths: 64,
} as const;

/** Illustrative budgets per call; not measured model performance. */
export const AVG_TOKENS_PER_CALL = 3_000;
export const AVG_MS_PER_CALL = 15_000;

const ID_RE = /^[A-Za-z0-9_-]{1,64}$/;

function paramIssues(n: GraphNode, push: (i: GraphIssue) => void) {
  const desc = NODE_KINDS_CATALOG[n.kind];
  const params = (n.params ?? {}) as Record<string, unknown>;
  const known = new Set(desc.params.map((d) => d.key));
  for (const k of Object.keys(params)) {
    if (!known.has(k)) push({ level: "error", code: "param.unknown", nodeId: n.id, message: `${desc.label}: unknown parameter "${k}"` });
  }
  for (const d of desc.params) {
    const v = params[d.key];
    if (v === undefined || v === null) continue;
    const bad = (why: string) => push({ level: "error", code: "param.invalid", nodeId: n.id, message: `${desc.label}: ${d.label} ${why}` });
    switch (d.type) {
      case "int":
      case "number":
        if (typeof v !== "number" || !Number.isFinite(v) || (d.type === "int" && !Number.isInteger(v)))
          bad(`must be ${d.type === "int" ? "an integer" : "a number"}`);
        else if ((d.min !== undefined && v < d.min) || (d.max !== undefined && v > d.max)) bad(`must be within ${d.min}–${d.max}`);
        break;
      case "bool":
        if (typeof v !== "boolean") bad("must be true/false");
        break;
      case "text":
        if (typeof v !== "string" || v.length > 80) bad("must be text (≤ 80 chars)");
        break;
      case "enum":
        if (!d.options?.some((o) => o.value === v)) bad(`must be one of ${d.options?.map((o) => o.value).join(", ")}`);
        break;
      case "severity":
        if (!SEVERITIES.includes(v as never)) bad("must be a severity");
        break;
      case "outcomes":
        if (!Array.isArray(v) || !v.length || !v.every((o) => AGENT_OUTCOMES.includes(o))) bad("must list at least one outcome");
        break;
      case "strategy":
        if (typeof v !== "string" || !BUILTIN_BY_KEY[v]) bad("must name a built-in strategy");
        break;
    }
  }
}

/** Every start→terminal path as node-id lists (DFS; the graph is checked acyclic first). */
function enumeratePaths(start: string, out: Map<string, GraphEdge[]>, limit: number): string[][] {
  const paths: string[][] = [];
  const walk = (id: string, acc: string[]) => {
    if (paths.length >= limit) return;
    const next = out.get(id) ?? [];
    if (!next.length) {
      paths.push([...acc, id]);
      return;
    }
    for (const e of next) walk(e.target, [...acc, id]);
  };
  walk(start, []);
  return paths;
}

function hasCycle(nodes: GraphNode[], out: Map<string, GraphEdge[]>): boolean {
  const state = new Map<string, 0 | 1 | 2>();
  const visit = (id: string): boolean => {
    const s = state.get(id);
    if (s === 1) return true;
    if (s === 2) return false;
    state.set(id, 1);
    for (const e of out.get(id) ?? []) if (visit(e.target)) return true;
    state.set(id, 2);
    return false;
  };
  return nodes.some((n) => visit(n.id));
}

export function validateGraph(g: unknown, defaults: RunDefaults = DEFAULT_RUN_DEFAULTS): ValidationResult {
  const issues: GraphIssue[] = [];
  const push = (i: GraphIssue) => issues.push(i);
  const fail = (): ValidationResult => ({ ok: false, issues, estimate: null });

  if (!g || typeof g !== "object") {
    push({ level: "error", code: "graph.shape", message: "The strategy graph must be an object." });
    return fail();
  }
  const graph = g as Partial<StrategyGraph>;
  if (graph.schemaVersion !== GRAPH_SCHEMA_VERSION)
    push({ level: "error", code: "graph.version", message: `Unsupported graph schema version (expected ${GRAPH_SCHEMA_VERSION}).` });
  if (!Array.isArray(graph.nodes) || !Array.isArray(graph.edges)) {
    push({ level: "error", code: "graph.shape", message: "The graph needs nodes[] and edges[]." });
    return fail();
  }
  const nodes = graph.nodes as GraphNode[],
    edges = graph.edges as GraphEdge[];
  if (nodes.length > GRAPH_LIMITS.maxNodes)
    push({ level: "error", code: "graph.size", message: `At most ${GRAPH_LIMITS.maxNodes} nodes.` });
  if (edges.length > GRAPH_LIMITS.maxEdges)
    push({ level: "error", code: "graph.size", message: `At most ${GRAPH_LIMITS.maxEdges} edges.` });

  // nodes
  const byId = new Map<string, GraphNode>();
  for (const n of nodes) {
    if (!n || typeof n.id !== "string" || !ID_RE.test(n.id)) {
      push({ level: "error", code: "node.id", message: "Every node needs an id of 1–64 characters [A-Za-z0-9_-]." });
      continue;
    }
    if (byId.has(n.id)) push({ level: "error", code: "node.duplicate", nodeId: n.id, message: `Duplicate node id "${n.id}".` });
    if (!NODE_KINDS.includes(n.kind as NodeKind)) {
      push({ level: "error", code: "node.kind", nodeId: n.id, message: `Unknown node kind "${String(n.kind)}".` });
      continue;
    }
    byId.set(n.id, n);
    paramIssues(n, push);
  }
  const starts = nodes.filter((n) => n.kind === "start");
  if (starts.length !== 1)
    push({ level: "error", code: "graph.start", message: `A strategy has exactly one Hypothesis (start) node — found ${starts.length}.` });
  if (!nodes.some((n) => n.kind === "verdict"))
    push({ level: "error", code: "graph.verdict", message: "A strategy needs at least one Verdict node." });

  // edges + ports
  const out = new Map<string, GraphEdge[]>();
  const edgeIds = new Set<string>();
  for (const e of edges) {
    if (!e || typeof e.id !== "string" || !ID_RE.test(e.id)) {
      push({ level: "error", code: "edge.id", message: "Every edge needs an id of 1–64 characters [A-Za-z0-9_-]." });
      continue;
    }
    if (edgeIds.has(e.id)) push({ level: "error", code: "edge.duplicate", edgeId: e.id, message: `Duplicate edge id "${e.id}".` });
    edgeIds.add(e.id);
    const s = byId.get(e.source),
      t = byId.get(e.target);
    if (!s || !t) {
      push({ level: "error", code: "edge.dangling", edgeId: e.id, message: "An edge points at a node that does not exist." });
      continue;
    }
    if (e.source === e.target) {
      push({ level: "error", code: "edge.self", edgeId: e.id, nodeId: s.id, message: "A node cannot connect to itself." });
      continue;
    }
    const port = e.sourcePort ?? "next";
    if (!NODE_KINDS_CATALOG[s.kind].ports.includes(port))
      push({
        level: "error",
        code: "edge.port",
        edgeId: e.id,
        nodeId: s.id,
        message: `${NODE_KINDS_CATALOG[s.kind].label} has no "${port}" output.`,
      });
    if (t.kind === "start")
      push({
        level: "error",
        code: "edge.into-start",
        edgeId: e.id,
        nodeId: t.id,
        message: "Nothing may connect into the Hypothesis node.",
      });
    out.set(s.id, [...(out.get(s.id) ?? []), e]);
  }
  for (const n of byId.values()) {
    const desc = NODE_KINDS_CATALOG[n.kind];
    const used = (out.get(n.id) ?? []).map((e) => e.sourcePort ?? "next");
    for (const port of desc.ports) {
      const count = used.filter((p) => p === port).length;
      if (count === 0)
        push({
          level: "error",
          code: "node.unconnected",
          nodeId: n.id,
          message: `${n.title ?? desc.label}: connect its "${port}" output.`,
        });
      if (count > 1)
        push({
          level: "error",
          code: "node.fanout",
          nodeId: n.id,
          message: `${n.title ?? desc.label}: "${port}" may lead to one step only (a run follows a single path).`,
        });
    }
  }
  if (issues.some((i) => i.level === "error")) return fail();

  if (hasCycle(nodes, out)) {
    push({
      level: "error",
      code: "graph.cycle",
      message: "Loops are not allowed — use Debate rounds, Converge or samples for repetition.",
    });
    return fail();
  }

  // paths: semantics + cost
  const paths = enumeratePaths(starts[0]!.id, out, GRAPH_LIMITS.maxPaths + 1);
  if (paths.length > GRAPH_LIMITS.maxPaths) {
    push({ level: "error", code: "graph.paths", message: `Too many distinct paths (> ${GRAPH_LIMITS.maxPaths}).` });
    return fail();
  }
  const reachable = new Set(paths.flat());
  for (const n of byId.values()) {
    if (!reachable.has(n.id))
      push({
        level: "warning",
        code: "node.orphan",
        nodeId: n.id,
        message: `${n.title ?? NODE_KINDS_CATALOG[n.kind].label} is not reachable from the Hypothesis node.`,
      });
  }
  const roles = new Set<AgentRole>();
  const pathCalls: CallRange[] = [];
  for (const path of paths) {
    let decided = false,
      spoken = false;
    const sum: CallRange = { min: 0, max: 0, typical: 0 };
    for (const id of path) {
      const n = byId.get(id)!;
      const desc = NODE_KINDS_CATALOG[n.kind];
      if (desc.readsExchange && !spoken)
        push({
          level: "warning",
          code: "path.empty-exchange",
          nodeId: n.id,
          message: `${n.title ?? desc.label} has no exchange to read on some path — add A.H / A.V / Debate before it.`,
        });
      if (n.kind === "gate" && !decided)
        push({
          level: "warning",
          code: "path.gate-undecided",
          nodeId: n.id,
          message: `${n.title ?? desc.label} has no decision to test on some path — it will always take "no".`,
        });
      if (n.kind === "verdict" && !decided)
        push({
          level: "warning",
          code: "path.no-decision",
          nodeId: n.id,
          message: `${n.title ?? desc.label} is reached without any deciding step — that path is always inconclusive.`,
        });
      decided ||= desc.decides;
      spoken ||= desc.speaks;
      for (const r of desc.roles(n)) roles.add(r);
      const c = desc.calls(n, defaults);
      sum.min += c.min;
      sum.max += c.max;
      sum.typical += c.typical;
    }
    pathCalls.push(sum);
  }
  const calls: CallRange = {
    min: Math.min(...pathCalls.map((c) => c.min)),
    max: Math.max(...pathCalls.map((c) => c.max)),
    typical: +(pathCalls.reduce((a, c) => a + c.typical, 0) / pathCalls.length).toFixed(1),
  };
  if (calls.max > GRAPH_LIMITS.maxCalls)
    push({
      level: "error",
      code: "cost.calls",
      message: `Worst case is ${calls.max} model calls per finding — the limit is ${GRAPH_LIMITS.maxCalls}.`,
    });
  if (calls.max === 0) push({ level: "warning", code: "cost.zero", message: "This strategy makes no model calls." });
  const scale = (k: number): CallRange => ({
    min: Math.round(calls.min * k),
    max: Math.round(calls.max * k),
    typical: Math.round(calls.typical * k),
  });
  return {
    ok: !issues.some((i) => i.level === "error"),
    issues: dedupe(issues),
    estimate: {
      calls,
      tokens: scale(AVG_TOKENS_PER_CALL),
      ms: scale(AVG_MS_PER_CALL),
      roles: AGENT_ROLES.filter((r) => roles.has(r)),
      paths: paths.length,
    },
  };
}

function dedupe(issues: GraphIssue[]): GraphIssue[] {
  const seen = new Set<string>();
  return issues.filter((i) => {
    const k = `${i.level}|${i.code}|${i.nodeId ?? ""}|${i.edgeId ?? ""}`;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
}

/** A fresh, valid starting graph for the studio's "New strategy". */
export function emptyGraph(): StrategyGraph {
  return {
    schemaVersion: GRAPH_SCHEMA_VERSION,
    nodes: [
      { id: "start", kind: "start" },
      { id: "classify", kind: "classify", params: { role: "classifier" } },
      { id: "verdict", kind: "verdict" },
    ],
    edges: [
      { id: "e1", source: "start", target: "classify" },
      { id: "e2", source: "classify", target: "verdict" },
    ],
  };
}
