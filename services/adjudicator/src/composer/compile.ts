/**
 * Graph → Strategy. A composed strategy is ordinary choreography over the SAME step functions the
 * hand-written strategies use (core/steps.ts), so it inherits everything the runner guarantees —
 * metered/capped/governed ctx.llm, grounded-citation downgrade, critical-TP escalation, ledger cap.
 * Nothing here can bypass the SafetyRunner: it only ever receives `ctx`.
 *
 * Execution walks one path from `start` to a `verdict` (gates choose a branch). Node semantics are
 * written to match the modules exactly — the parity tests in test/composer.test.ts run every
 * `exact` template from @agentic-security-review/strategy-graph against its module under a scripted LLM.
 *
 * Imports from the frozen paths are read-only; no frozen file is modified (pre-registration).
 */
import { atOrAboveSeverity, GRAPH_STRATEGY_PREFIX, type Severity } from "@agentic-security-review/domain";
import {
  NODE_KINDS_CATALOG, validateGraph, type GraphEdge, type GraphNode, type NodeParams, type StrategyGraph,
} from "@agentic-security-review/strategy-graph";
import type { AhCase, AvAssessment, Citation, Outcome } from "../agents/schema.ts";
import {
  adjudicate, ahArgue, asResult, avAssess, classifyDirect, debateRounds, majority, panelVote, stanceToOutcome,
} from "../core/steps.ts";
import { DEFAULT_CAPS } from "../core/models.ts";
import type { Caps, StrategyContext, StrategyKey, StrategyMeta, StrategyResult, Strategy } from "../core/types.ts";
import { getStrategy } from "../strategies/index.ts";

export interface ComposedDefinition {
  /** Must start with "graph:" — never a built-in key. */
  key: string;
  title: string;
  version: number;
  graph: StrategyGraph;
}

export class GraphCompileError extends Error {
  constructor(message: string, readonly issues: { code: string; message: string; nodeId?: string }[] = []) { super(message); }
}

interface RunState {
  parts: string[];
  current?: StrategyResult;
  lastAssess?: AvAssessment;
  lastArgue?: AhCase;
  path: string[];
}

type Exec = (ctx: StrategyContext, node: GraphNode, st: RunState) => Promise<"next" | "yes" | "no" | "stop">;
const params = <K extends keyof NodeParams>(n: GraphNode, _k: K) => (n.params ?? {}) as NodeParams[K];
const threshold = (ctx: StrategyContext, v: number | null | undefined) => v ?? ctx.config.extra.citationThreshold ?? 0.5;
const priorExchange = (st: RunState) => (st.parts.length ? `Prior exchange:\n${st.parts.join("\n")}` : "");

const EXEC: Record<GraphNode["kind"], Exec> = {
  async start() { return "next"; },

  async classify(ctx, n, st) {
    const p = params(n, "classify");
    st.current = asResult(await classifyDirect(ctx, { role: p.role ?? "classifier", label: p.label ?? "classify" }));
    return "next";
  },

  async assess(ctx, n, st) {
    const p = params(n, "assess");
    const context = p.context ?? "blind";
    const extra = context === "exchange" ? priorExchange(st) || undefined
      : context === "revise" ? `Your earlier (blind) assessment: ${JSON.stringify(st.lastAssess)}\n\nA.H's argument: ${JSON.stringify(st.lastArgue)}`
      : undefined;
    const av = await avAssess(ctx, { adversarial: p.stance === "adversarial", label: p.label ?? "A.V", extra });
    st.parts.push(`${p.speaker ?? "A.V"}: [${av.stance}] ${av.reasoning}`);
    st.lastAssess = av;
    st.current = asResult({ outcome: stanceToOutcome(av.stance, av.confidence, threshold(ctx, p.threshold)), confidence: av.confidence, citations: av.citations, reasoning: av.reasoning });
    return "next";
  },

  async argue(ctx, n, st) {
    const p = params(n, "argue");
    const extra = p.context === "exchange" ? priorExchange(st) || undefined : undefined;
    const ah = await ahArgue(ctx, { label: p.label ?? "A.H", extra });
    st.parts.push(`${p.speaker ?? "A.H"}: ${ah.argument}`);
    st.lastArgue = ah;
    return "next";
  },

  async debate(ctx, n, st) {
    const p = params(n, "debate");
    const { rounds, exchange } = await debateRounds(ctx, { n: p.rounds ?? ctx.config.rounds, evidenceForced: p.evidenceForced === true });
    if (exchange) st.parts.push(exchange);
    const final = rounds[rounds.length - 1]?.av;
    const outcome = final ? stanceToOutcome(final.stance, final.confidence, threshold(ctx, p.threshold)) : "inconclusive";
    st.current = asResult({ outcome, confidence: final?.confidence ?? 0.3, citations: final?.citations ?? [], reasoning: final?.reasoning ?? "no rounds" }, { rounds: rounds.length });
    return "next";
  },

  async judge(ctx, n, st) {
    const p = params(n, "judge");
    st.current = asResult(await adjudicate(ctx, { label: p.label ?? "adjudicator", exchange: st.parts.join("\n") }));
    return "next";
  },

  async panel(ctx, n, st) {
    const p = params(n, "panel");
    const panel = await panelVote(ctx, { k: p.k ?? ctx.config.panelK, exchange: st.parts.join("\n") });
    const citations = panel.verdicts.filter((v) => v.outcome === panel.outcome).flatMap((v) => v.citations);
    st.current = asResult({ outcome: panel.outcome, confidence: panel.confidence, citations, reasoning: `Panel vote ${JSON.stringify(panel.split)}` }, { split: panel.split, votes: panel.verdicts.map((v) => v.outcome) });
    return "next";
  },

  // design rule, step for step (labels included) — continuing any exchange already on the path.
  async converge(ctx, n, st) {
    const p = params(n, "converge");
    const thr = threshold(ctx, p.threshold);
    const rounds = p.rounds ?? ctx.config.rounds;
    const parts = [...st.parts];
    for (let i = 1; i <= rounds; i++) {
      const extra = parts.length ? `Prior exchange:\n${parts.join("\n")}` : "";
      const ah = await ahArgue(ctx, { label: `A.H round ${i}`, extra });
      parts.push(`A.H (round ${i}): ${ah.argument}`);
      const anti = await avAssess(ctx, { adversarial: true, label: `A.V-anti round ${i}`, extra: `${extra}\nA.H: ${ah.argument}` });
      const neut = await avAssess(ctx, { adversarial: false, label: `A.V-neutral round ${i}`, extra: `${extra}\nA.H: ${ah.argument}` });
      const oA = stanceToOutcome(anti.stance, anti.confidence, thr);
      const oN = stanceToOutcome(neut.stance, neut.confidence, thr);
      parts.push(`A.V-anti → ${oA}; A.V-neutral → ${oN}`);
      if (oA === oN && oA !== "inconclusive") {
        ctx.note("converged", { round: i, outcome: oA });
        st.parts = parts;
        st.current = asResult({ outcome: oA, confidence: Math.min(anti.confidence, neut.confidence), citations: [...anti.citations, ...neut.citations], reasoning: `Converged at round ${i}: ${neut.reasoning}` }, { convergedRound: i });
        return "next";
      }
    }
    st.parts = parts;
    st.current = asResult({ outcome: "inconclusive", confidence: 0.4, citations: [], reasoning: `No convergence in ${rounds} rounds → human.` }, { convergedRound: null });
    return "next";
  },

  // A built-in as one step; samples > 1 = E3 self-consistency over it (same majority + wording).
  async builtin(ctx, n, st) {
    const p = params(n, "builtin");
    const inner = getStrategy(p.strategy ?? "now-blind-neutral");
    const m = Math.max(1, p.samples === null ? ctx.config.samples : (p.samples ?? 1));
    if (m === 1) { st.current = await inner.run(ctx); return "next"; }
    const runs: { outcome: Outcome; citations: Citation[] }[] = [];
    for (let i = 0; i < m; i++) {
      const r = await inner.run(ctx);
      runs.push({ outcome: r.outcome, citations: r.citations });
      ctx.note(`e3-run-${i}`, r.outcome);
    }
    const maj = majority(runs.map((r) => r.outcome));
    const citations = runs.filter((r) => r.outcome === maj.outcome).flatMap((r) => r.citations);
    st.current = asResult({ outcome: maj.outcome, confidence: maj.agreement, citations, reasoning: `Self-consistency over ${m} runs: ${JSON.stringify(maj.split)} (stability ${maj.agreement.toFixed(2)})` }, { stability: maj.agreement, split: maj.split, outcomes: runs.map((r) => r.outcome) });
    return "next";
  },

  async gate(ctx, n, st) {
    const p = params(n, "gate");
    const c = st.current;
    let pass = !!c && (p.outcomes ?? ["refuted_fp"]).includes(c.outcome) && c.confidence >= (p.minConfidence ?? 0.9);
    if (pass && p.blockAtOrAbove && atOrAboveSeverity(ctx.case.severity, p.blockAtOrAbove as Severity)) {
      ctx.note(`gate-blocked:${n.id}`, `severity ${ctx.case.severity} ≥ ${p.blockAtOrAbove}`); pass = false;
    }
    if (pass && p.blockTraceStepsAtLeast && ctx.case.traceSteps >= p.blockTraceStepsAtLeast) {
      ctx.note(`gate-blocked:${n.id}`, `trace ${ctx.case.traceSteps} ≥ ${p.blockTraceStepsAtLeast} steps`); pass = false;
    }
    ctx.note(`gate:${n.id}`, pass ? "yes" : "no");
    return pass ? "yes" : "no";
  },

  async verdict() { return "stop"; },
};

const NO_DECISION: StrategyResult = {
  outcome: "inconclusive", confidence: 0.3, citations: [], reasoning: "The strategy reached a verdict without a deciding step.",
};

function deciderOf(g: StrategyGraph): StrategyMeta["decider"] {
  const kinds = new Set(g.nodes.map((n) => n.kind));
  return kinds.has("gate") ? "tier2" : kinds.has("panel") ? "panel" : kinds.has("converge") ? "consensus"
    : kinds.has("judge") ? "judge" : "self";
}

/** Caps for a composed strategy: the defaults, widened to the graph's own worst case (never past
 *  the validator's 60-call ceiling) — the same mechanism built-ins use via meta.caps. */
export function capsFor(maxCalls: number): Partial<Caps> {
  const calls = Math.max(DEFAULT_CAPS.maxCalls, Math.min(60, Math.ceil(maxCalls)));
  return {
    maxCalls: calls,
    maxTokens: Math.max(DEFAULT_CAPS.maxTokens, Math.min(480_000, calls * 8_000)),
    maxMs: Math.max(DEFAULT_CAPS.maxMs, Math.min(900_000, calls * 25_000)),
  };
}

/** Validate and compile. Throws GraphCompileError when the graph has errors. */
export function compileGraph(def: ComposedDefinition): Strategy {
  if (!def.key.startsWith(GRAPH_STRATEGY_PREFIX)) throw new GraphCompileError(`a composed strategy key must start with "${GRAPH_STRATEGY_PREFIX}"`);
  const v = validateGraph(def.graph);
  if (!v.ok || !v.estimate) {
    const errs = v.issues.filter((i) => i.level === "error");
    throw new GraphCompileError(`invalid strategy graph: ${errs.map((e) => e.message).join("; ")}`, errs);
  }
  const graph: StrategyGraph = JSON.parse(JSON.stringify(def.graph));
  const byId = new Map(graph.nodes.map((n) => [n.id, n]));
  const out = new Map<string, GraphEdge[]>();
  for (const e of graph.edges) out.set(e.source, [...(out.get(e.source) ?? []), e]);
  const start = graph.nodes.find((n) => n.kind === "start")!;
  const blind = graph.nodes.some((n) => n.kind === "assess" && (n.params as NodeParams["assess"] | undefined)?.context !== "exchange");

  const meta: StrategyMeta = {
    key: def.key as StrategyKey, // the frozen StrategyKey union cannot name runtime keys; registry.ts guards the namespace
    title: def.title,
    badge: "custom" as StrategyMeta["badge"],
    stance: "either",
    blindFirst: blind ? "optional" : false,
    decider: deciderOf(graph),
    multiModel: false,
    roles: v.estimate.roles,
    costStars: v.estimate.calls.typical <= 1 ? 1 : v.estimate.calls.typical <= 5 ? 2 : v.estimate.calls.typical <= 10 ? 3 : 4,
    caps: capsFor(v.estimate.calls.max),
  };

  return {
    meta,
    async run(ctx) {
      const st: RunState = { parts: [], path: [] };
      let node: GraphNode | undefined = start;
      for (let guard = 0; node && guard <= graph.nodes.length; guard++) {
        st.path.push(node.id);
        const port = await EXEC[node.kind](ctx, node, st);
        if (port === "stop") break;
        const from: string = node.id;
        const edge: GraphEdge | undefined = (out.get(from) ?? []).find((e) => (e.sourcePort ?? "next") === port);
        node = edge ? byId.get(edge.target) : undefined;
      }
      const result = st.current ?? NO_DECISION;
      ctx.note("composed-path", st.path);
      return { ...result, signals: { ...(result.signals ?? {}), composed: { key: def.key, version: def.version, path: st.path } } };
    },
  };
}

/** Labels of node kinds, for messages. */
export const nodeLabel = (k: GraphNode["kind"]) => NODE_KINDS_CATALOG[k].label;
