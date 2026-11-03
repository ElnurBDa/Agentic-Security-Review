/** Canvas node renderers — one look per category, ports as handles (gate: yes / no). */

import { NODE_KINDS_CATALOG, type NodeKind } from "@agentic-security-review/strategy-graph";
import { Handle, type NodeProps, Position } from "@xyflow/react";
import { type Brain, CircleDot, Flag, Gavel, GitFork, Layers, MessagesSquare, Repeat, Scale, Sparkles, Swords, Users } from "lucide-react";
import { memo } from "react";
import { cn } from "@/shared/lib/cn";
import type { FlowNode } from "./adapter";

export const KIND_ICON: Record<NodeKind, typeof Brain> = {
  start: CircleDot,
  classify: Sparkles,
  assess: Scale,
  argue: Swords,
  debate: MessagesSquare,
  judge: Gavel,
  panel: Users,
  converge: Repeat,
  builtin: Layers,
  gate: GitFork,
  verdict: Flag,
};
const TONE: Record<string, string> = {
  flow: "border-border-strong bg-surface-2",
  agent: "border-border bg-surface",
  ensemble: "border-chart-5/40 bg-surface",
  control: "border-warning/50 bg-surface",
};

function summary(n: FlowNode["data"]["node"]): string {
  const p = (n.params ?? {}) as Record<string, unknown>;
  switch (n.kind) {
    case "classify":
      return String(p.role ?? "classifier");
    case "assess":
      return `${p.stance ?? "neutral"} · ${p.context ?? "blind"}`;
    case "argue":
      return p.context === "exchange" ? "sees the exchange" : "sees the case";
    case "debate":
      return `${p.rounds ?? "n"} rounds${p.evidenceForced ? " · evidence-forced" : ""}`;
    case "panel":
      return `K = ${p.k ?? "inherit"}`;
    case "converge":
      return `≤ ${p.rounds ?? "n"} rounds`;
    case "builtin":
      return `${p.strategy ?? "?"}${p.samples === null ? " × M" : Number(p.samples ?? 1) > 1 ? ` × ${p.samples}` : ""}`;
    case "gate":
      return `${((p.outcomes as string[] | undefined) ?? ["refuted_fp"]).join("/")} ≥ ${p.minConfidence ?? 0.9}${p.blockAtOrAbove ? ` · not ≥ ${p.blockAtOrAbove}` : ""}`;
    case "judge":
      return String(p.label ?? "adjudicator");
    default:
      return "";
  }
}

const handle = "!size-2.5 !border-2 !border-surface !bg-border-strong";

function StepNode({ data, selected, type }: NodeProps<FlowNode>) {
  const d = NODE_KINDS_CATALOG[type as NodeKind];
  const Icon = KIND_ICON[type as NodeKind];
  const n = data.node;
  const terminal = type === "verdict";
  return (
    <div
      className={cn(
        "w-[220px] rounded-xl border px-3 py-2.5 shadow-[var(--shadow-soft)] transition-shadow",
        TONE[d.category],
        selected && "ring-2 ring-primary",
        terminal && "border-primary/40 bg-primary-soft",
      )}
    >
      {type !== "start" ? <Handle type="target" position={Position.Top} className={handle} /> : null}
      <div className="flex items-center gap-2">
        <span
          className={cn(
            "grid size-7 shrink-0 place-items-center rounded-lg",
            terminal ? "bg-primary text-primary-foreground" : "bg-surface-3 text-foreground",
          )}
        >
          <Icon className="size-4" />
        </span>
        <div className="min-w-0">
          <div className="truncate text-[13px] font-semibold">{n.title ?? d.label}</div>
          <div className="truncate text-[11px] text-muted-foreground">{summary(n) || d.label}</div>
        </div>
      </div>
      {type === "gate" ? (
        <>
          <Handle id="yes" type="source" position={Position.Bottom} style={{ left: "28%" }} className={cn(handle, "!bg-success")} />
          <Handle id="no" type="source" position={Position.Bottom} style={{ left: "72%" }} className={cn(handle, "!bg-danger")} />
          <div className="mt-1.5 flex justify-between px-6 text-[10px] font-semibold">
            <span className="text-success">yes</span>
            <span className="text-danger">no</span>
          </div>
        </>
      ) : !terminal ? (
        <Handle id="next" type="source" position={Position.Bottom} className={handle} />
      ) : null}
    </div>
  );
}

const Memo = memo(StepNode);
export const nodeTypes = Object.fromEntries((Object.keys(NODE_KINDS_CATALOG) as NodeKind[]).map((k) => [k, Memo]));
