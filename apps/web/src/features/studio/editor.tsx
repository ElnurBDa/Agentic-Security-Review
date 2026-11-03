/**
 * The Strategy Studio canvas. Validation and the cost estimate run in the browser with the SAME
 * package the server re-validates with (@agentic-security-review/strategy-graph), so feedback is instant and
 * can never disagree with what the server accepts.
 */

import {
  type GraphNode,
  NODE_KINDS_CATALOG,
  type NodeKind,
  PALETTE,
  type StrategyGraph,
  validateGraph,
} from "@agentic-security-review/strategy-graph";
import {
  addEdge,
  Background,
  BackgroundVariant,
  type Connection,
  Controls,
  ReactFlow,
  ReactFlowProvider,
  useEdgesState,
  useNodesState,
  useReactFlow,
} from "@xyflow/react";
import { AlertTriangle, CheckCircle2, Info, Plus, Wand2 } from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import { RoleAvatar } from "@/entities";
import { cn } from "@/shared/lib/cn";
import { fmtCompact, fmtDuration } from "@/shared/lib/format";
import { useTheme } from "@/shared/theme/theme";
import { Button, Card, Tip } from "@/shared/ui";
import { type FlowEdge, type FlowNode, fromFlow, layout, newId, toFlow, toFlowEdge } from "./adapter";
import { Inspector } from "./inspector";
import { KIND_ICON, nodeTypes } from "./nodes";

const DEFAULT_PARAMS: Partial<Record<NodeKind, Record<string, unknown>>> = {
  classify: { role: "classifier" },
  assess: { stance: "neutral", context: "exchange" },
  argue: { context: "exchange" },
  debate: { rounds: null, evidenceForced: false },
  panel: { k: null },
  converge: { rounds: null },
  builtin: { strategy: "now-blind-neutral", samples: 1 },
  gate: { outcomes: ["refuted_fp"], minConfidence: 0.9, blockAtOrAbove: "high", blockTraceStepsAtLeast: null },
};

interface EditorProps {
  graph: StrategyGraph;
  readOnly?: boolean;
  onChange?(g: StrategyGraph): void;
}

function EditorInner({ graph, readOnly, onChange }: EditorProps) {
  const { t } = useTranslation();
  const { resolved } = useTheme();
  const rf = useReactFlow<FlowNode, FlowEdge>();
  const initial = useMemo(() => toFlow(graph), [graph]);
  const [nodes, setNodes, onNodesChange] = useNodesState<FlowNode>(initial.nodes);
  const [edges, setEdges, onEdgesChange] = useEdgesState<FlowEdge>(initial.edges);
  const [selected, setSelected] = useState<string | null>(null);
  const current = useMemo(() => fromFlow(nodes, edges), [nodes, edges]);
  const v = useMemo(() => validateGraph(current), [current]);
  useEffect(() => {
    onChange?.(current);
  }, [current, onChange]);

  const onConnect = useCallback(
    (c: Connection) => {
      if (readOnly || !c.source || !c.target) return;
      const port = (c.sourceHandle ?? "next") as "next" | "yes" | "no";
      // a run follows ONE path: connecting a port replaces whatever it was connected to
      setEdges((es) =>
        addEdge(
          { ...toFlowEdge({ id: newId("e"), source: c.source!, target: c.target!, sourcePort: port }) },
          es.filter((e) => !(e.source === c.source && (e.data?.port ?? "next") === port)),
        ),
      );
    },
    [readOnly, setEdges],
  );

  /** Insert a step after the selected one (rewiring its "next"), or drop it free near the centre. */
  const add = (kind: NodeKind) => {
    if (readOnly) return;
    const id = newId(kind);
    const sel = nodes.find((n) => n.id === selected);
    const node: GraphNode = { id, kind, ...(DEFAULT_PARAMS[kind] ? { params: DEFAULT_PARAMS[kind] as never } : {}) };
    const pos = sel
      ? { x: sel.position.x, y: sel.position.y + 120 }
      : rf.screenToFlowPosition({ x: window.innerWidth / 2, y: window.innerHeight / 2 });
    setNodes((ns) => [...ns.map((n) => ({ ...n, selected: false })), { id, type: kind, position: pos, data: { node }, selected: true }]);
    if (sel && NODE_KINDS_CATALOG[sel.data.node.kind].ports.includes("next")) {
      setEdges((es) => {
        const out = es.find((e) => e.source === sel.id && (e.data?.port ?? "next") === "next");
        const rest = es.filter((e) => e !== out);
        const added = [toFlowEdge({ id: newId("e"), source: sel.id, target: id })];
        if (out && NODE_KINDS_CATALOG[kind].ports.includes("next"))
          added.push(toFlowEdge({ id: newId("e"), source: id, target: out.target }));
        return [...rest, ...added];
      });
    }
    setSelected(id);
  };

  const tidy = () => setNodes((ns) => layout(ns, edges));
  const selNode = nodes.find((n) => n.id === selected)?.data.node ?? null;
  const errors = v.issues.filter((i) => i.level === "error"),
    warnings = v.issues.filter((i) => i.level === "warning");
  const focus = (nodeId?: string) => {
    if (!nodeId) return;
    setSelected(nodeId);
    const n = nodes.find((x) => x.id === nodeId);
    if (n) void rf.setCenter(n.position.x + 110, n.position.y + 40, { zoom: 1, duration: 300 });
  };

  return (
    <div className="grid items-start gap-3 xl:grid-cols-[13rem_minmax(0,1fr)_20rem]">
      <Card className="h-fit p-3">
        <div className="mb-2 text-xs font-semibold text-muted-foreground uppercase tracking-wide">{t("studio.palette")}</div>
        <ul className="grid grid-cols-2 gap-1.5 xl:grid-cols-1">
          {PALETTE.map((k) => {
            const d = NODE_KINDS_CATALOG[k];
            const Icon = KIND_ICON[k];
            return (
              <li key={k}>
                <Tip content={d.description} side="right">
                  <button
                    type="button"
                    disabled={readOnly}
                    onClick={() => add(k)}
                    className="flex w-full items-center gap-2 rounded-lg border border-border px-2.5 py-2 text-left text-[13px] hover:border-primary/40 hover:bg-primary-soft/40 disabled:opacity-50"
                  >
                    <Icon className="size-4 shrink-0 text-muted-foreground" />
                    <span className="truncate">{d.label}</span>
                    <Plus className="ml-auto size-3.5 text-subtle-foreground" />
                  </button>
                </Tip>
              </li>
            );
          })}
        </ul>
        <p className="mt-3 text-[11px] leading-relaxed text-subtle-foreground">{t("studio.dragHint")}</p>
      </Card>

      <Card className="relative h-[34rem] overflow-hidden xl:h-[calc(100dvh-15rem)] xl:min-h-[34rem]">
        <ReactFlow<FlowNode, FlowEdge>
          nodes={nodes}
          edges={edges}
          nodeTypes={nodeTypes}
          colorMode={resolved}
          onNodesChange={readOnly ? undefined : onNodesChange}
          onEdgesChange={readOnly ? undefined : onEdgesChange}
          onConnect={onConnect}
          onSelectionChange={({ nodes: s }) => setSelected(s[0]?.id ?? null)}
          nodesDraggable={!readOnly}
          nodesConnectable={!readOnly}
          elementsSelectable
          deleteKeyCode={readOnly ? null : ["Backspace", "Delete"]}
          fitView
          fitViewOptions={{ padding: 0.25, maxZoom: 1 }}
          minZoom={0.3}
          maxZoom={1.6}
          proOptions={{ hideAttribution: true }}
          defaultEdgeOptions={{ type: "smoothstep", style: { strokeWidth: 2 } }}
        >
          <Background variant={BackgroundVariant.Dots} gap={18} size={1.2} color="var(--border-strong)" />
          <Controls showInteractive={false} position="bottom-left" />
        </ReactFlow>
        {!readOnly ? (
          <Button size="sm" variant="outline" className="absolute top-3 right-3" onClick={tidy}>
            <Wand2 />
            Tidy
          </Button>
        ) : null}
      </Card>

      <div className="space-y-3">
        <Card className="p-4">
          <div className="mb-3 text-xs font-semibold text-muted-foreground uppercase tracking-wide">{t("studio.inspector")}</div>
          <Inspector
            node={selNode}
            readOnly={readOnly}
            onChange={(n) => setNodes((ns) => ns.map((x) => (x.id === n.id ? { ...x, data: { node: n } } : x)))}
          />
        </Card>
        <Card className="p-4">
          <div className="mb-2 text-xs font-semibold text-muted-foreground uppercase tracking-wide">{t("studio.estimate")}</div>
          {v.estimate ? (
            <div className="space-y-2 text-sm">
              <div className="flex justify-between">
                <span className="text-muted-foreground">{t("studio.callsLabel")}</span>
                <span className="tabular font-medium">
                  {v.estimate.calls.min === v.estimate.calls.max
                    ? t("studio.callsExact", { count: v.estimate.calls.max })
                    : t("studio.calls", { min: String(v.estimate.calls.min), max: String(v.estimate.calls.max) })}
                </span>
              </div>
              <div className="flex justify-between">
                <span className="text-muted-foreground">{t("studio.tokensLabel")}</span>
                <span className="tabular font-medium">{t("studio.tokens", { value: fmtCompact(v.estimate.tokens.typical) })}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-muted-foreground">{t("studio.timeLabel")}</span>
                <span className="tabular font-medium">
                  {v.estimate.ms.min === v.estimate.ms.max
                    ? fmtDuration(v.estimate.ms.max)
                    : `${fmtDuration(v.estimate.ms.min)} – ${fmtDuration(v.estimate.ms.max)}`}
                </span>
              </div>
              <div className="flex justify-between">
                <span className="text-muted-foreground">{t("studio.paths", { count: v.estimate.paths })}</span>
              </div>
              <div className="flex flex-wrap items-center gap-1 pt-1">
                {v.estimate.roles.map((r) => (
                  <RoleAvatar key={r} role={r} size="sm" />
                ))}
              </div>
            </div>
          ) : (
            <p className="text-sm text-muted-foreground">—</p>
          )}
        </Card>
        <Card className="p-4">
          <div className="mb-2 flex items-center justify-between text-xs font-semibold text-muted-foreground uppercase tracking-wide">
            {t("studio.validation")}
            {v.ok ? <CheckCircle2 className="size-4 text-success" /> : <AlertTriangle className="size-4 text-danger" />}
          </div>
          {!v.issues.length ? (
            <p className="text-sm text-success">{t("studio.noIssues")}</p>
          ) : (
            <ul className="space-y-1.5">
              {[...errors, ...warnings].map((i, k) => (
                <li key={k}>
                  <button
                    type="button"
                    onClick={() => focus(i.nodeId)}
                    className={cn(
                      "flex w-full items-start gap-2 rounded-md px-2 py-1.5 text-left text-xs",
                      i.level === "error" ? "bg-danger/8 text-danger" : "bg-warning/10 text-warning",
                    )}
                  >
                    {i.level === "error" ? (
                      <AlertTriangle className="mt-0.5 size-3.5 shrink-0" />
                    ) : (
                      <Info className="mt-0.5 size-3.5 shrink-0" />
                    )}
                    <span className="text-foreground/85">{i.message}</span>
                  </button>
                </li>
              ))}
            </ul>
          )}
        </Card>
      </div>
    </div>
  );
}

export function StrategyEditor(p: EditorProps) {
  return (
    <ReactFlowProvider>
      <EditorInner {...p} />
    </ReactFlowProvider>
  );
}
