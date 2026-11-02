import { useNavigate } from "@tanstack/react-router";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { SeverityBadge } from "@/entities";
import { cn } from "@/shared/lib/cn";
import { Checkbox, Skeleton, Switch } from "@/shared/ui";
import type { Facets } from "./queries";
import { csvSet, type HbSearch, toggleCsv } from "./search";

type Key = "severities" | "classes" | "tools" | "repos" | "categories" | "cwes";

function FacetGroup({
  title,
  field,
  items,
  search,
  render,
  collapsedCount = 8,
}: {
  title: string;
  field: Key;
  items: { value: string; label?: string | null; count: number }[];
  search: HbSearch;
  render?: (v: string) => React.ReactNode;
  collapsedCount?: number;
}) {
  const { t } = useTranslation();
  const navigate = useNavigate({ from: "/hypotheses/" });
  const [all, setAll] = useState(false);
  const sel = csvSet(search[field]);
  const shown = all ? items : items.slice(0, collapsedCount);
  if (!items.length) return null;
  return (
    <fieldset className="space-y-1">
      <legend className="mb-1.5 flex w-full items-center justify-between text-xs font-semibold text-muted-foreground">
        {title}
        {sel.size ? (
          <button
            type="button"
            className="text-[11px] font-normal text-link hover:underline"
            onClick={() => navigate({ search: (p) => ({ ...p, [field]: undefined }) })}
          >
            {t("common.clear")}
          </button>
        ) : null}
      </legend>
      {shown.map((it) => {
        const id = `${field}-${it.value}`;
        return (
          <label
            key={it.value}
            htmlFor={id}
            className={cn(
              "flex cursor-pointer items-center gap-2 rounded-md px-1.5 py-1 text-[13px] hover:bg-surface-2",
              sel.has(it.value) && "bg-surface-2",
            )}
          >
            <Checkbox
              id={id}
              checked={sel.has(it.value)}
              onCheckedChange={() => navigate({ search: (p) => ({ ...p, [field]: toggleCsv(p[field], it.value) }) })}
            />
            <span className="min-w-0 flex-1 truncate">{render ? render(it.value) : (it.label ?? it.value)}</span>
            <span className="tabular text-[11px] text-subtle-foreground">{it.count}</span>
          </label>
        );
      })}
      {items.length > collapsedCount ? (
        <button type="button" className="px-1.5 text-xs text-link hover:underline" onClick={() => setAll((a) => !a)}>
          {all ? t("common.close") : t("hb.facet.more", { count: items.length - collapsedCount })}
        </button>
      ) : null}
    </fieldset>
  );
}

export function FacetRail({ facets, search, className }: { facets?: Facets; search: HbSearch; className?: string }) {
  const { t } = useTranslation();
  const navigate = useNavigate({ from: "/hypotheses/" });
  if (!facets)
    return (
      <div className={cn("space-y-3", className)}>
        {Array.from({ length: 5 }, (_, i) => (
          <Skeleton key={i} className="h-24" />
        ))}
      </div>
    );
  const order = ["critical", "high", "medium", "low", "info"];
  return (
    <div className={cn("space-y-5", className)}>
      <FacetGroup
        title={t("hb.facet.severity")}
        field="severities"
        search={search}
        items={[...facets.severity].sort((a, b) => order.indexOf(a.value) - order.indexOf(b.value))}
        render={(v) => <SeverityBadge severity={v} />}
      />
      <FacetGroup
        title={t("hb.facet.class")}
        field="classes"
        search={search}
        items={facets.findingClass}
        render={(v) => t(`enum.findingClass.${v as "sast"}`, { defaultValue: v })}
      />
      <FacetGroup
        title={t("hb.facet.tools")}
        field="tools"
        search={search}
        items={facets.tools}
        render={(v) => <span className="font-mono text-xs">{v}</span>}
      />
      <FacetGroup
        title={t("hb.facet.repos")}
        field="repos"
        search={search}
        items={facets.repos.map((r) => ({ value: r.value, label: r.label, count: r.count }))}
        render={undefined}
      />
      <FacetGroup title={t("hb.facet.category")} field="categories" search={search} items={facets.category} collapsedCount={6} />
      <FacetGroup
        title={t("hb.facet.cwe")}
        field="cwes"
        search={search}
        items={facets.cwe}
        collapsedCount={5}
        render={(v) => <span className="font-mono text-xs">{v}</span>}
      />
      <div className="space-y-2.5 border-t border-border pt-4">
        {(
          [
            ["hasTrace", t("hb.facet.hasTrace")],
            ["suppressed", t("hb.facet.suppressed")],
          ] as const
        ).map(([k, label]) => (
          <label key={k} className="flex items-center justify-between gap-2 text-[13px]">
            {label}
            <Switch
              checked={search[k] === true}
              onCheckedChange={(v) => navigate({ search: (p) => ({ ...p, [k]: v ? true : undefined }) })}
              aria-label={label}
            />
          </label>
        ))}
      </div>
    </div>
  );
}
