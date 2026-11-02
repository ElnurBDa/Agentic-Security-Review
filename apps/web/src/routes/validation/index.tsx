import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { createFileRoute, Link, useNavigate } from "@tanstack/react-router";
import { GitBranchPlus, GitCompareArrows, ListChecks, RefreshCw, Trash2 } from "lucide-react";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";
import { RunStatusBadge, StrategyChip } from "@/entities";
import { useCan } from "@/features/session/hooks";
import { OutcomeBar } from "@/features/validation/outcome-bar";
import { runsQuery } from "@/features/validation/queries";
import { api, errorMessage, unwrap } from "@/shared/api/client";
import { fmtCompact, fmtRelative } from "@/shared/lib/format";
import { useNow } from "@/shared/lib/hooks";
import { Badge, Button, Checkbox, EmptyState, ErrorState, PageHeader, Progress, Segmented, Skeleton } from "@/shared/ui";

export const Route = createFileRoute("/validation/")({ component: Runs });

function Runs() {
  const { t } = useTranslation();
  const can = useCan();
  const now = useNow(15_000);
  const navigate = useNavigate();
  const [status, setStatus] = useState<"all" | "running" | "completed">("all");
  const q = useQuery({
    ...runsQuery(status === "all" ? undefined : status),
    refetchInterval: (qq) => (qq.state.data?.some((r) => r.status === "running" || r.status === "queued") ? 5000 : false),
  });
  const [pick, setPick] = useState<string[]>([]);
  const toggle = (id: string) => setPick((p) => (p.includes(id) ? p.filter((x) => x !== id) : [...p.slice(-1), id]));
  const qc = useQueryClient();
  const del = useMutation({
    mutationFn: (id: string) => unwrap(api.api.runs({ id }).delete()),
    onSuccess: () => {
      toast.success(t("runs.deleted"));
      setPick([]);
      void qc.invalidateQueries({ queryKey: ["runs"] });
    },
    onError: (e) => toast.error(errorMessage(e)),
  });
  const rerun = useMutation({
    mutationFn: (id: string) => unwrap(api.api.runs({ id }).rerun.post()),
    onSuccess: () => {
      toast.success(t("runs.rerunStarted"));
      void qc.invalidateQueries({ queryKey: ["runs"] });
    },
    onError: (e) => toast.error(errorMessage(e)),
  });
  return (
    <div className="space-y-5">
      <PageHeader
        title={t("runs.title")}
        description={t("runs.subtitle")}
        actions={
          <>
            {pick.length === 2 ? (
              <Button variant="outline" onClick={() => navigate({ to: "/validation/compare", search: { a: pick[0]!, b: pick[1]! } })}>
                <GitCompareArrows />
                {t("runs.compare")}
              </Button>
            ) : null}
            {can.analyze ? (
              <Button asChild variant="primary">
                <Link to="/validation/new">
                  <GitBranchPlus />
                  {t("runs.new")}
                </Link>
              </Button>
            ) : null}
          </>
        }
      />
      <Segmented<typeof status>
        value={status}
        onValueChange={setStatus}
        options={[
          { value: "all", label: t("common.all") },
          { value: "running", label: t("enum.runStatus.running") },
          { value: "completed", label: t("enum.runStatus.completed") },
        ]}
      />
      {q.isError ? (
        <ErrorState error={q.error} onRetry={() => q.refetch()} />
      ) : q.isLoading ? (
        <Skeleton className="h-80" />
      ) : !q.data?.length ? (
        <EmptyState
          icon={ListChecks}
          title={t("runs.empty.title")}
          body={t("runs.empty.body")}
          action={
            can.analyze ? (
              <Button asChild variant="primary">
                <Link to="/validation/new">{t("runs.new")}</Link>
              </Button>
            ) : undefined
          }
        />
      ) : (
        <div className="overflow-x-auto rounded-xl border border-border bg-surface">
          <table className="w-full min-w-[960px] table-fixed text-sm">
            <colgroup>
              <col className="w-10" />
              <col />
              <col className="w-32" />
              <col className="w-[15%]" />
              <col className="w-[15%]" />
              <col className="w-20" />
              <col className="w-32" />
            </colgroup>
            <thead className="bg-surface-2/60 text-left text-xs text-muted-foreground">
              <tr>
                <th className="px-3 py-2">
                  <span className="sr-only">{t("runs.compare")}</span>
                </th>
                <th className="py-2 font-medium">{t("runs.col.run")}</th>
                <th className="py-2 font-medium">{t("runs.col.status")}</th>
                <th className="py-2 font-medium">{t("runs.col.progress")}</th>
                <th className="py-2 font-medium">{t("runs.col.outcomes")}</th>
                <th className="py-2 text-right font-medium">{t("runs.col.cost")}</th>
                <th className="px-3 py-2 text-right font-medium">{t("runs.col.started")}</th>
              </tr>
            </thead>
            <tbody>
              {q.data.map((r) => {
                const plan = r.plan as {
                  route?: { playbookName?: string | null; strategy?: string | null };
                  model?: { executed?: string; substituted?: boolean };
                };
                const pct = r.totals.total ? (100 * r.totals.done) / r.totals.total : 0;
                return (
                  <tr key={r.id} className="border-t border-border/70 hover:bg-surface-2/50">
                    <td className="px-3">
                      <Checkbox
                        checked={pick.includes(r.id)}
                        onCheckedChange={() => toggle(r.id)}
                        aria-label={`${t("runs.compare")} ${r.name}`}
                      />
                    </td>
                    <td className="py-2.5 pr-4">
                      <Link
                        to="/validation/runs/$runId"
                        params={{ runId: r.id }}
                        className="block truncate font-medium hover:text-primary hover:underline"
                      >
                        {r.name}
                      </Link>
                      <div className="mt-1 flex min-w-0 items-center gap-1.5 text-xs text-muted-foreground">
                        <Badge variant={r.mode === "production" ? "primary" : "neutral"}>{r.mode}</Badge>
                        {plan.route?.strategy ? (
                          <StrategyChip strategy={plan.route.strategy} />
                        ) : (
                          <span className="truncate">{plan.route?.playbookName}</span>
                        )}
                        <span className="shrink-0">
                          · {plan.model?.executed}
                          {plan.model?.substituted ? " (mock)" : ""}
                        </span>
                      </div>
                    </td>
                    <td className="py-2.5">
                      <RunStatusBadge status={r.status} />
                    </td>
                    <td className="py-2.5 pr-4">
                      <Progress
                        value={pct}
                        indeterminate={r.status === "running" && !r.totals.done}
                        tone={r.status === "completed" ? "success" : "primary"}
                      />
                      <div className="mt-1 text-xs text-muted-foreground tabular">
                        {r.totals.done} / {r.totals.total}
                      </div>
                    </td>
                    <td className="py-2.5 pr-4">
                      <OutcomeBar outcomes={r.totals.outcomes} />
                    </td>
                    <td className="py-2.5 text-right text-xs text-muted-foreground tabular">{fmtCompact(r.totals.usage.tokens)}</td>
                    <td className="px-3 py-2.5 text-right text-xs text-subtle-foreground tabular">
                      <div className="flex items-center justify-end gap-2">
                        <span>{fmtRelative(r.startedAt ?? r.createdAt, now)}</span>
                        {can.analyze && r.status !== "running" && r.status !== "queued" ? (
                          <button
                            type="button"
                            aria-label={t("runs.rerun")}
                            title={t("runs.rerun")}
                            className="shrink-0 text-subtle-foreground transition-colors hover:text-primary disabled:opacity-50"
                            disabled={rerun.isPending && rerun.variables === r.id}
                            onClick={() => rerun.mutate(r.id)}
                          >
                            <RefreshCw className="size-3.5" />
                          </button>
                        ) : null}
                        {can.admin && r.status !== "running" && r.status !== "queued" ? (
                          <button
                            type="button"
                            aria-label={t("runs.delete")}
                            title={t("runs.delete")}
                            className="shrink-0 text-subtle-foreground transition-colors hover:text-danger"
                            onClick={() => {
                              if (window.confirm(t("runs.deleteConfirm", { name: r.name }))) del.mutate(r.id);
                            }}
                          >
                            <Trash2 className="size-3.5" />
                          </button>
                        ) : null}
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
