import { Link } from "@tanstack/react-router";
import { useVirtualizer } from "@tanstack/react-virtual";
import { GitCommitHorizontal, Loader2 } from "lucide-react";
import { useEffect, useRef } from "react";
import { useTranslation } from "react-i18next";
import { ClassBadge, OutcomeBadge, SeverityBadge, ToolChip } from "@/entities";
import { cn } from "@/shared/lib/cn";
import { fmtRelative } from "@/shared/lib/format";
import { useNow } from "@/shared/lib/hooks";
import { Checkbox, Skeleton, Tip } from "@/shared/ui";
import type { HypothesisRow } from "./queries";

// literal class strings (Tailwind scans source text — never build class names dynamically)
const COLS = "grid-cols-[2.25rem_6rem_minmax(0,2fr)_minmax(0,1.1fr)_9.5rem_5.5rem]";
const ROW_COLS = "md:grid-cols-[2.25rem_6rem_minmax(0,2fr)_minmax(0,1.1fr)_9.5rem_5.5rem]";

export function HypothesisTable({
  rows,
  total,
  loading,
  fetchingMore,
  hasMore,
  onLoadMore,
  selected,
  onToggle,
  onToggleAll,
  allSelected,
}: {
  rows: HypothesisRow[];
  total: number;
  loading: boolean;
  fetchingMore: boolean;
  hasMore: boolean;
  onLoadMore(): void;
  selected: Set<string>;
  onToggle(id: string): void;
  onToggleAll(): void;
  allSelected: boolean | "indeterminate";
}) {
  const { t } = useTranslation();
  const now = useNow(60_000);
  const parent = useRef<HTMLDivElement>(null);
  const v = useVirtualizer({ count: rows.length, getScrollElement: () => parent.current, estimateSize: () => 60, overscan: 12 });
  const items = v.getVirtualItems();
  const last = items[items.length - 1];
  useEffect(() => {
    if (last && last.index >= rows.length - 20 && hasMore && !fetchingMore) onLoadMore();
  }, [last, rows.length, hasMore, fetchingMore, onLoadMore]);

  return (
    <div
      role="table"
      aria-rowcount={total}
      aria-label={t("hb.title")}
      className="overflow-hidden rounded-xl border border-border bg-surface"
    >
      <div
        role="row"
        className={cn(
          "hidden items-center gap-3 border-b border-border bg-surface-2/60 px-3 py-2 text-xs font-medium text-muted-foreground md:grid",
          COLS,
        )}
      >
        <div role="columnheader">
          <Checkbox checked={allSelected} onCheckedChange={onToggleAll} aria-label="Select all loaded" />
        </div>
        <div role="columnheader">{t("hb.col.severity")}</div>
        <div role="columnheader">{t("hb.col.hypothesis")}</div>
        <div role="columnheader">
          {t("hb.col.location")} · {t("hb.col.tools")}
        </div>
        <div role="columnheader">{t("hb.col.status")}</div>
        <div role="columnheader" className="text-right">
          {t("hb.col.seen")}
        </div>
      </div>
      <div ref={parent} className="h-[calc(100dvh-17rem)] min-h-[24rem] overflow-y-auto" role="rowgroup">
        {loading ? (
          <div className="space-y-2 p-3">
            {Array.from({ length: 10 }, (_, i) => (
              <Skeleton key={i} className="h-11" />
            ))}
          </div>
        ) : (
          <div style={{ height: v.getTotalSize(), position: "relative" }}>
            {items.map((vi) => {
              const r = rows[vi.index]!;
              const on = selected.has(r.id);
              return (
                <div
                  key={r.id}
                  role="row"
                  aria-rowindex={vi.index + 2}
                  aria-selected={on}
                  data-index={vi.index}
                  ref={v.measureElement}
                  className={cn(
                    "absolute inset-x-0 grid grid-cols-[2.25rem_minmax(0,1fr)] items-center gap-x-3 gap-y-1 border-b border-border/70 px-3 py-2.5 transition-colors hover:bg-surface-2/70 md:gap-y-0",
                    ROW_COLS,
                    on && "bg-primary-soft/40",
                  )}
                  style={{ transform: `translateY(${vi.start}px)` }}
                >
                  <div role="cell">
                    <Checkbox checked={on} onCheckedChange={() => onToggle(r.id)} aria-label={`Select ${r.title}`} />
                  </div>
                  <div role="cell" className="hidden md:block">
                    <SeverityBadge severity={r.severity} />
                  </div>
                  <div role="cell" className="min-w-0">
                    <Link
                      to="/hypotheses/$findingId"
                      params={{ findingId: r.id }}
                      className="block truncate text-[13.5px] font-medium hover:text-primary hover:underline"
                    >
                      {r.title}
                    </Link>
                    <div className="mt-0.5 flex min-w-0 items-center gap-1.5 overflow-hidden whitespace-nowrap text-xs text-muted-foreground">
                      <span className="md:hidden">
                        <SeverityBadge severity={r.severity} compact />
                      </span>
                      <ClassBadge cls={r.findingClass} />
                      {r.cwe ? <span className="shrink-0 font-mono">{r.cwe}</span> : null}
                      <span className="min-w-0 truncate">{r.category}</span>
                      {r.traceSteps > 0 ? (
                        <Tip content={t("hb.traceSteps", { count: r.traceSteps })}>
                          <span className="inline-flex items-center gap-0.5 text-subtle-foreground">
                            <GitCommitHorizontal className="size-3.5" />
                            {r.traceSteps}
                          </span>
                        </Tip>
                      ) : null}
                    </div>
                  </div>
                  <div role="cell" className="col-start-2 min-w-0 md:col-start-auto">
                    <div
                      className="truncate font-mono text-[12px] text-muted-foreground"
                      title={`${r.file ?? ""}${r.line ? `:${r.line}` : ""}`}
                    >
                      {r.file ? `${r.file.split("/").slice(-2).join("/")}${r.line ? `:${r.line}` : ""}` : "—"}
                    </div>
                    <div className="mt-0.5 flex min-w-0 items-center gap-1 overflow-hidden whitespace-nowrap">
                      <span className="truncate text-[11px] text-subtle-foreground">{r.repository}</span>
                      {r.tools.slice(0, 2).map((x) => (
                        <ToolChip key={x} tool={x} />
                      ))}
                    </div>
                  </div>
                  <div role="cell" className="col-start-2 flex flex-wrap items-center gap-1 md:col-start-auto">
                    {r.activeJob ? (
                      <span className="inline-flex items-center gap-1 text-xs text-primary">
                        <Loader2 className="size-3.5 animate-spin" />
                        {t("hb.running")}
                      </span>
                    ) : r.decision ? (
                      <OutcomeBadge outcome={r.decision.outcome} by="human" short />
                    ) : r.ai ? (
                      <OutcomeBadge outcome={r.ai.outcome} confidence={r.ai.confidence} />
                    ) : (
                      <span className="text-xs text-subtle-foreground">{t("enum.review.unreviewed")}</span>
                    )}
                    {r.sourceState.suppressed || r.sourceState.waived ? (
                      <Tip content={t("hb.suppressedAtSource")}>
                        <span className="rounded border border-dashed border-border-strong px-1 text-[10px] text-muted-foreground">
                          src
                        </span>
                      </Tip>
                    ) : null}
                  </div>
                  <div role="cell" className="hidden text-right text-xs text-subtle-foreground tabular md:block">
                    {fmtRelative(r.lastSeenAt, now)}
                  </div>
                </div>
              );
            })}
          </div>
        )}
        {fetchingMore ? (
          <div className="flex justify-center py-3">
            <Loader2 className="size-4 animate-spin text-muted-foreground" />
          </div>
        ) : null}
      </div>
    </div>
  );
}
