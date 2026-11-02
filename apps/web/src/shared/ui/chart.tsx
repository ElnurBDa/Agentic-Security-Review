/**
 * Chart kit (dataviz method): recessive axes/grid, thin marks with rounded data-ends, a legend for
 * ≥ 2 series, a styled hover tooltip, and a table view on every chart (identity is never colour
 * alone; light-mode slots under 3:1 require the table). Colours are CSS tokens validated by
 * scripts — components never invent hues.
 */
import { BarChart3, Table2 } from "lucide-react";
import { type ReactNode, useState } from "react";
import type { TooltipContentProps } from "recharts";
import { cn } from "@/shared/lib/cn";
import { Card, CardDescription, CardHeader, CardTitle } from "./card";
import { Tip } from "./overlay";

export const AXIS = { tick: { fill: "var(--muted-foreground)", fontSize: 11 }, axisLine: false, tickLine: false } as const;
export const GRID = { stroke: "var(--chart-grid)", strokeDasharray: "3 3", vertical: false } as const;

export interface Series {
  key: string;
  label: string;
  color: string;
}

export function Legend({ series, className }: { series: Series[]; className?: string }) {
  if (series.length < 2) return null;
  return (
    <ul className={cn("flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-muted-foreground", className)}>
      {series.map((s) => (
        <li key={s.key} className="inline-flex items-center gap-1.5">
          <span className="size-2.5 rounded-[3px]" style={{ background: s.color }} aria-hidden />
          {s.label}
        </li>
      ))}
    </ul>
  );
}

/** Tooltip body used by every Recharts chart (text in text tokens; colour only on the swatch). */
export function ChartTooltip({
  active,
  payload,
  label,
  formatter,
  labelFormatter,
}: Partial<TooltipContentProps<number, string>> & {
  formatter?: (v: number, key: string) => ReactNode;
  labelFormatter?: (l: unknown) => ReactNode;
}) {
  if (!active || !payload?.length) return null;
  return (
    <div className="min-w-40 rounded-lg border border-border bg-surface px-3 py-2 text-xs shadow-[var(--shadow-pop)]">
      {label !== undefined ? (
        <div className="mb-1.5 font-medium text-foreground">{labelFormatter ? labelFormatter(label) : String(label)}</div>
      ) : null}
      <ul className="space-y-1">
        {payload
          .filter((p) => p.value !== undefined)
          .map((p) => (
            <li key={String(p.dataKey)} className="flex items-center gap-2">
              <span className="size-2 rounded-[2px]" style={{ background: (p.color ?? p.payload?.fill) as string }} aria-hidden />
              <span className="text-muted-foreground">{p.name}</span>
              <span className="tabular ml-auto pl-3 font-medium text-foreground">
                {formatter ? formatter(Number(p.value), String(p.dataKey)) : String(p.value)}
              </span>
            </li>
          ))}
      </ul>
    </div>
  );
}

/** A titled chart card with a legend and a chart ⇄ table toggle. */
export function ChartCard({
  title,
  description,
  series,
  table,
  children,
  actions,
  className,
  bodyClassName,
  info,
}: {
  title: ReactNode;
  description?: ReactNode;
  series?: Series[];
  table?: ReactNode;
  children: ReactNode;
  actions?: ReactNode;
  className?: string;
  bodyClassName?: string;
  info?: ReactNode;
}) {
  const [asTable, setAsTable] = useState(false);
  return (
    <Card className={cn("flex min-w-0 flex-col", className)}>
      <CardHeader className="pb-1">
        <div className="min-w-0">
          <CardTitle className="flex items-center gap-1.5">
            {title}
            {info}
          </CardTitle>
          {description ? <CardDescription>{description}</CardDescription> : null}
        </div>
        <div className="flex items-center gap-1">
          {actions}
          {table ? (
            <Tip content={asTable ? "Chart" : "Table view"}>
              <button
                type="button"
                onClick={() => setAsTable((v) => !v)}
                aria-pressed={asTable}
                aria-label={asTable ? "Show chart" : "Show table"}
                className="rounded-md p-1.5 text-muted-foreground hover:bg-surface-2 hover:text-foreground"
              >
                {asTable ? <BarChart3 className="size-4" /> : <Table2 className="size-4" />}
              </button>
            </Tip>
          ) : null}
        </div>
      </CardHeader>
      {series && !asTable ? <Legend series={series} className="px-5 pb-1" /> : null}
      <div className={cn("min-h-0 flex-1 px-3 pb-4", bodyClassName)}>
        {asTable && table ? <div className="max-h-80 overflow-auto px-2">{table}</div> : children}
      </div>
    </Card>
  );
}

/** Compact data table for the table view. */
export function DataTable({
  columns,
  rows,
}: {
  columns: { key: string; label: ReactNode; align?: "right" }[];
  rows: Record<string, ReactNode>[];
}) {
  return (
    <table className="w-full text-xs">
      <thead className="sticky top-0 bg-surface text-muted-foreground">
        <tr>
          {columns.map((c) => (
            <th
              key={c.key}
              className={cn("border-b border-border px-2 py-1.5 font-medium", c.align === "right" ? "text-right" : "text-left")}
            >
              {c.label}
            </th>
          ))}
        </tr>
      </thead>
      <tbody>
        {rows.map((r, i) => (
          <tr key={i} className="border-b border-border/60 last:border-0">
            {columns.map((c) => (
              <td key={c.key} className={cn("tabular px-2 py-1.5", c.align === "right" && "text-right")}>
                {r[c.key]}
              </td>
            ))}
          </tr>
        ))}
      </tbody>
    </table>
  );
}

/** Inline sparkline (SVG) for stat tiles — a single series, so no legend. */
export function Sparkline({ values, className, color = "var(--chart-1)" }: { values: number[]; className?: string; color?: string }) {
  if (values.length < 2) return null;
  const w = 100,
    h = 28,
    max = Math.max(...values, 1),
    min = Math.min(...values, 0);
  const pts = values.map((v, i) => [(i / (values.length - 1)) * w, h - 2 - ((v - min) / (max - min || 1)) * (h - 4)] as const);
  const d = pts.map(([x, y], i) => `${i ? "L" : "M"}${x.toFixed(1)},${y.toFixed(1)}`).join(" ");
  return (
    <svg viewBox={`0 0 ${w} ${h}`} preserveAspectRatio="none" className={cn("h-7 w-full", className)} aria-hidden>
      <path d={`${d} L${w},${h} L0,${h} Z`} fill={color} opacity={0.12} />
      <path
        d={d}
        fill="none"
        stroke={color}
        strokeWidth={2}
        vectorEffect="non-scaling-stroke"
        strokeLinejoin="round"
        strokeLinecap="round"
      />
    </svg>
  );
}
