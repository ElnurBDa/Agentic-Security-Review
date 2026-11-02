import { useInfiniteQuery, useQuery } from "@tanstack/react-query";
import { createFileRoute, Link, useNavigate } from "@tanstack/react-router";
import { Boxes, GitBranchPlus, SlidersHorizontal, X } from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import { FacetRail } from "@/features/hypotheses/facets";
import { hypothesesInfinite, hypothesisFacets } from "@/features/hypotheses/queries";
import { parseHbSearch, type ReviewFilter } from "@/features/hypotheses/search";
import { HypothesisTable } from "@/features/hypotheses/table";
import { useCan } from "@/features/session/hooks";
import { handOffScope } from "@/features/validation/handoff";
import { fmtNumber } from "@/shared/lib/format";
import { useDebounced } from "@/shared/lib/hooks";
import { Button, EmptyState, ErrorState, Input, PageHeader, Segmented, Select, Sheet } from "@/shared/ui";

export const Route = createFileRoute("/hypotheses/")({
  validateSearch: parseHbSearch,
  component: HypothesisBase,
});

function HypothesisBase() {
  const { t } = useTranslation();
  const search = Route.useSearch();
  const navigate = useNavigate({ from: "/hypotheses/" });
  const can = useCan();
  const [q, setQ] = useState(search.q ?? "");
  const dq = useDebounced(q, 300);
  useEffect(() => {
    if ((search.q ?? "") !== dq) void navigate({ search: (p) => ({ ...p, q: dq || undefined }), replace: true });
  }, [dq, navigate, search.q]);
  const [filtersOpen, setFiltersOpen] = useState(false);
  const list = useInfiniteQuery(hypothesesInfinite(search));
  const facets = useQuery(hypothesisFacets(search));
  const rows = useMemo(() => list.data?.pages.flatMap((p) => p.items) ?? [], [list.data]);
  const total = list.data?.pages[0]?.total ?? 0;
  const [selected, setSelected] = useState<Set<string>>(new Set());
  // biome-ignore lint/correctness/useExhaustiveDependencies: a new filter starts a new selection
  useEffect(() => setSelected(new Set()), [search]);
  const toggle = useCallback(
    (id: string) =>
      setSelected((s) => {
        const n = new Set(s);
        if (n.has(id)) n.delete(id);
        else n.add(id);
        return n;
      }),
    [],
  );
  const allLoaded = rows.length > 0 && rows.every((r) => selected.has(r.id));
  const counts = facets.data?.review;

  const validateSelected = () => {
    handOffScope({ kind: "ids", ids: [...selected], label: t("wizard.scope.fromSelection", { count: selected.size }) });
    void navigate({ to: "/validation/new" });
  };
  const validateMatching = () => {
    handOffScope({ kind: "filter", filter: search, count: total });
    void navigate({ to: "/validation/new" });
  };
  const activeFilters =
    ["severities", "classes", "tools", "repos", "categories", "cwes"].filter((k) => search[k as keyof typeof search]).length +
    (search.hasTrace ? 1 : 0) +
    (search.suppressed ? 1 : 0);

  return (
    <div className="space-y-4">
      <PageHeader
        title={t("hb.title")}
        description={t("hb.subtitle")}
        actions={
          can.analyze ? (
            <>
              {selected.size ? (
                <Button variant="primary" onClick={validateSelected}>
                  <GitBranchPlus />
                  {t("hb.validateSelected", { count: selected.size })}
                </Button>
              ) : null}
              {!selected.size && total ? (
                <Button variant="soft" onClick={validateMatching}>
                  <GitBranchPlus />
                  {t("hb.validateMatching", { count: total })}
                </Button>
              ) : null}
            </>
          ) : null
        }
      />
      <div className="flex flex-wrap items-center gap-2">
        <Segmented<ReviewFilter>
          value={search.review ?? "unreviewed"}
          onValueChange={(review) => navigate({ search: (p) => ({ ...p, review }) })}
          ariaLabel={t("hb.review.label")}
          options={(["unreviewed", "ai_assessed", "decided", "all"] as const).map((r) => ({
            value: r,
            label: t(`hb.review.${r}`),
            count: r === "all" ? undefined : counts?.[r],
          }))}
        />
        <div className="relative min-w-[12rem] flex-1 sm:max-w-sm">
          <Input value={q} onChange={(e) => setQ(e.target.value)} placeholder={t("hb.searchPlaceholder")} aria-label={t("common.search")} />
          {q ? (
            <button
              type="button"
              onClick={() => setQ("")}
              className="absolute top-2 right-2 rounded p-0.5 text-muted-foreground hover:text-foreground"
              aria-label={t("common.clear")}
            >
              <X className="size-4" />
            </button>
          ) : null}
        </div>
        <div className="w-40">
          <Select
            size="md"
            ariaLabel={t("hb.sort.label")}
            value={search.sort ?? "severity"}
            onValueChange={(sort) => navigate({ search: (p) => ({ ...p, sort: sort as NonNullable<typeof p.sort> }) })}
            options={(["severity", "lastSeen", "firstSeen", "title"] as const).map((s) => ({ value: s, label: t(`hb.sort.${s}`) }))}
          />
        </div>
        <Button variant="outline" className="lg:hidden" onClick={() => setFiltersOpen(true)}>
          <SlidersHorizontal />
          {t("hb.filters")}
          {activeFilters ? ` · ${activeFilters}` : ""}
        </Button>
        <span className="ml-auto text-xs text-muted-foreground tabular">
          {t("common.showing", { shown: fmtNumber(rows.length), total: fmtNumber(total) })}
          {selected.size ? (
            <>
              {" "}
              ·{" "}
              <button type="button" className="text-link hover:underline" onClick={() => setSelected(new Set())}>
                {t("common.clearSelection")}
              </button>
            </>
          ) : null}
        </span>
      </div>
      <div className="grid gap-5 lg:grid-cols-[15rem_minmax(0,1fr)]">
        <aside className="hidden lg:block">
          <div className="sticky top-20 max-h-[calc(100dvh-6rem)] overflow-y-auto pr-1">
            <FacetRail facets={facets.data} search={search} />
          </div>
        </aside>
        <div className="min-w-0">
          {list.isError ? (
            <ErrorState error={list.error} onRetry={() => list.refetch()} />
          ) : !list.isLoading && !rows.length ? (
            <EmptyState
              icon={Boxes}
              title={t("hb.empty.title")}
              body={t("hb.empty.body")}
              action={
                <div className="flex gap-2">
                  <Button asChild variant="outline">
                    <Link to="/hypotheses" search={{ review: "all" }}>
                      {t("common.reset")}
                    </Link>
                  </Button>
                  <Button asChild variant="primary">
                    <Link to="/connectors">{t("hb.empty.connect")}</Link>
                  </Button>
                </div>
              }
            />
          ) : (
            <HypothesisTable
              rows={rows}
              total={total}
              loading={list.isLoading}
              fetchingMore={list.isFetchingNextPage}
              hasMore={!!list.hasNextPage}
              onLoadMore={() => void list.fetchNextPage()}
              selected={selected}
              onToggle={toggle}
              allSelected={allLoaded ? true : selected.size ? "indeterminate" : false}
              onToggleAll={() => setSelected(allLoaded ? new Set() : new Set(rows.map((r) => r.id)))}
            />
          )}
        </div>
      </div>
      <Sheet open={filtersOpen} onOpenChange={setFiltersOpen} title={t("hb.filters")}>
        <div className="p-4">
          <FacetRail facets={facets.data} search={search} />
        </div>
      </Sheet>
    </div>
  );
}
