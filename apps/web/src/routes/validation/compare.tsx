import { useQuery } from "@tanstack/react-query";
import { createFileRoute, Link } from "@tanstack/react-router";
import { ChevronLeft } from "lucide-react";
import { useTranslation } from "react-i18next";
import { OutcomeBadge, SeverityBadge, StrategyChip } from "@/entities";
import { runsQuery } from "@/features/validation/queries";
import { api, unwrap } from "@/shared/api/client";
import { qk } from "@/shared/api/keys";
import { Card, CardContent, CardHeader, CardTitle, EmptyState, ErrorState, PageHeader, Select, Skeleton } from "@/shared/ui";

export const Route = createFileRoute("/validation/compare")({
  validateSearch: (s: Record<string, unknown>): { a?: string; b?: string } => ({
    a: typeof s.a === "string" ? s.a : undefined,
    b: typeof s.b === "string" ? s.b : undefined,
  }),
  component: Compare,
});

const OUT = ["supported_tp", "refuted_fp", "hardening", "inconclusive", "pending"];

function Compare() {
  const { t } = useTranslation();
  const { a, b } = Route.useSearch();
  const navigate = Route.useNavigate();
  const runs = useQuery(runsQuery());
  const cmp = useQuery({
    queryKey: qk.runs.compare(a ?? "", b ?? ""),
    enabled: !!a && !!b,
    queryFn: () => unwrap(api.api.runs.compare.get({ query: { a: a!, b: b! } })),
  });
  const opts = (runs.data ?? []).map((r) => ({ value: r.id, label: r.name, hint: `${r.mode} · ${r.totals.done}/${r.totals.total}` }));
  const nameOf = (id?: string) => runs.data?.find((r) => r.id === id)?.name ?? "—";
  const keys = OUT.filter((o) => cmp.data && (cmp.data.matrix[o] || Object.values(cmp.data.matrix).some((m) => m[o])));
  const max = Math.max(1, ...Object.values(cmp.data?.matrix ?? {}).flatMap((m) => Object.values(m)));
  return (
    <div className="space-y-5">
      <Link to="/validation" className="inline-flex items-center gap-1 text-sm text-muted-foreground hover:text-foreground">
        <ChevronLeft className="size-4" />
        {t("nav.runs")}
      </Link>
      <PageHeader title={t("runs.compareTitle")} />
      <div className="grid gap-3 sm:grid-cols-2">
        <Select
          value={a}
          onValueChange={(v) => navigate({ search: (p) => ({ ...p, a: v }) })}
          options={opts}
          placeholder="Run A"
          ariaLabel="Run A"
        />
        <Select
          value={b}
          onValueChange={(v) => navigate({ search: (p) => ({ ...p, b: v }) })}
          options={opts}
          placeholder="Run B"
          ariaLabel="Run B"
        />
      </div>
      {!a || !b ? (
        <EmptyState title={t("runs.compareTitle")} body={t("runs.pickTwo")} />
      ) : cmp.isError ? (
        <ErrorState error={cmp.error} />
      ) : !cmp.data ? (
        <Skeleton className="h-64" />
      ) : cmp.data.shared === 0 ? (
        <EmptyState title={t("runs.noShared")} body={t("runs.noSharedBody")} />
      ) : (
        <div className="grid gap-4 xl:grid-cols-[minmax(0,26rem)_minmax(0,1fr)]">
          <Card>
            <CardHeader>
              <div>
                <CardTitle>
                  {cmp.data.agreement != null ? t("runs.agreement", { pct: String(Math.round(cmp.data.agreement * 100)) }) : "—"}
                </CardTitle>
                <p className="text-xs text-muted-foreground">{t("runs.shared", { count: cmp.data.shared })}</p>
              </div>
            </CardHeader>
            <CardContent>
              <div className="grid gap-[2px] text-xs" style={{ gridTemplateColumns: `8.5rem repeat(${keys.length}, minmax(0,1fr))` }}>
                <div className="text-[10px] text-subtle-foreground">A ↓ · B →</div>
                {keys.map((k) => (
                  <div key={k} className="grid place-items-center pb-1">
                    <OutcomeBadge outcome={k} short />
                  </div>
                ))}
                {keys.map((ra) => (
                  <div key={ra} className="contents">
                    <div className="flex items-center">
                      <OutcomeBadge outcome={ra} />
                    </div>
                    {keys.map((rb) => {
                      const n = cmp.data!.matrix[ra]?.[rb] ?? 0;
                      return (
                        <div
                          key={rb}
                          title={`${ra} → ${rb}: ${n}`}
                          className="grid h-9 place-items-center rounded-[3px] tabular"
                          style={{
                            background: n
                              ? `color-mix(in oklab, ${ra === rb ? "var(--chart-3)" : "var(--chart-1)"} ${12 + (70 * n) / max}%, var(--surface))`
                              : "var(--surface-2)",
                          }}
                        >
                          {n || ""}
                        </div>
                      );
                    })}
                  </div>
                ))}
              </div>
              <p className="mt-3 text-xs text-muted-foreground">
                A = {nameOf(a)}
                <br />B = {nameOf(b)}
              </p>
            </CardContent>
          </Card>
          <Card className="min-w-0">
            <CardHeader>
              <CardTitle>{t("runs.disagreements")}</CardTitle>
            </CardHeader>
            <CardContent className="overflow-x-auto">
              {cmp.data.disagreements.length === 0 ? <p className="text-sm text-muted-foreground">{t("runs.noDisagreements")}</p> : null}
              <table className="w-full min-w-[560px] text-sm">
                <tbody>
                  {cmp.data.disagreements.map((d) => (
                    <tr key={d.findingId} className="border-t border-border/70">
                      <td className="py-2 pr-2">
                        <SeverityBadge severity={d.severity} compact />
                      </td>
                      <td className="max-w-0 py-2 pr-3">
                        <Link to="/hypotheses/$findingId" params={{ findingId: d.findingId }} className="block truncate hover:underline">
                          {d.title}
                        </Link>
                      </td>
                      <td className="py-2">
                        <div className="flex items-center gap-1">
                          <StrategyChip strategy={d.a.strategy} />
                          <OutcomeBadge outcome={d.a.outcome} short />
                        </div>
                      </td>
                      <td className="py-2">
                        <div className="flex items-center gap-1">
                          <StrategyChip strategy={d.b.strategy} />
                          <OutcomeBadge outcome={d.b.outcome} short />
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </CardContent>
          </Card>
        </div>
      )}
    </div>
  );
}
