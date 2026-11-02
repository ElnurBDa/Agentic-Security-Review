import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { createFileRoute, Link } from "@tanstack/react-router";
import { Ban, ChevronLeft, FlaskConical, MessagesSquare, RotateCw } from "lucide-react";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";
import { JobStatusIcon, OutcomeBadge, RunStatusBadge, SeverityBadge, StrategyChip } from "@/entities";
import { useCan } from "@/features/session/hooks";
import { OutcomeBar } from "@/features/validation/outcome-bar";
import { runJobsQuery, runQuery } from "@/features/validation/queries";
import { TranscriptSheet } from "@/features/validation/transcript";
import { api, errorMessage, unwrap } from "@/shared/api/client";
import { fmtCompact, fmtDate, fmtDuration, fmtNumber } from "@/shared/lib/format";
import { Badge, Button, Callout, Card, CardContent, CardHeader, CardTitle, Dialog, ErrorState, Segmented, Skeleton } from "@/shared/ui";

export const Route = createFileRoute("/validation/runs/$runId")({ component: RunPage });

function Ring({ pct }: { pct: number }) {
  const r = 26,
    c = 2 * Math.PI * r;
  return (
    <svg viewBox="0 0 64 64" className="size-16 -rotate-90" role="img" aria-label={`${Math.round(pct)}% done`}>
      <circle cx="32" cy="32" r={r} fill="none" stroke="var(--surface-3)" strokeWidth="6" />
      <circle
        cx="32"
        cy="32"
        r={r}
        fill="none"
        stroke="var(--primary)"
        strokeWidth="6"
        strokeLinecap="round"
        strokeDasharray={c}
        strokeDashoffset={c * (1 - pct / 100)}
        className="transition-[stroke-dashoffset] duration-700"
      />
    </svg>
  );
}

function Stat({ label, value, sub }: { label: string; value: React.ReactNode; sub?: React.ReactNode }) {
  return (
    <div>
      <div className="text-xs text-muted-foreground">{label}</div>
      <div className="tabular mt-0.5 text-xl font-semibold">{value}</div>
      {sub ? <div className="text-xs text-subtle-foreground">{sub}</div> : null}
    </div>
  );
}

function RunPage() {
  const { t } = useTranslation();
  const { runId } = Route.useParams();
  const can = useCan();
  const qc = useQueryClient();
  const [status, setStatus] = useState<"all" | "running" | "queued" | "succeeded" | "failed">("all");
  const [job, setJob] = useState<{ id: string; title: string } | null>(null);
  const [confirmCancel, setConfirmCancel] = useState(false);
  const live = (d?: { run: { status: string } }) => (d && ["queued", "running"].includes(d.run.status) ? 3000 : false);
  const q = useQuery({ ...runQuery(runId), refetchInterval: (x) => live(x.state.data) });
  const jobs = useQuery({ ...runJobsQuery(runId, status === "all" ? undefined : status), refetchInterval: () => live(q.data) });
  const cancel = useMutation({
    mutationFn: () => unwrap(api.api.runs({ id: runId }).cancel.post()),
    onSuccess: () => {
      setConfirmCancel(false);
      void qc.invalidateQueries({ queryKey: ["runs"] });
    },
    onError: (e) => toast.error(errorMessage(e)),
  });
  const retry = useMutation({
    mutationFn: () => unwrap(api.api.runs({ id: runId })["retry-failed"].post()),
    onSuccess: (r) => {
      toast.success(`${r.requeued} requeued`);
      void qc.invalidateQueries({ queryKey: ["runs"] });
    },
    onError: (e) => toast.error(errorMessage(e)),
  });

  if (q.isLoading)
    return (
      <div className="space-y-4">
        <Skeleton className="h-10 w-1/2" />
        <Skeleton className="h-32" />
        <Skeleton className="h-96" />
      </div>
    );
  if (q.isError || !q.data) return <ErrorState error={q.error} onRetry={() => q.refetch()} />;
  const { run, totals } = q.data;
  const plan = run.plan as {
    route?: { playbookName?: string | null; strategy?: string | null };
    model?: { requested: string; executed: string; substituted: boolean; reason: string | null };
    byStrategy?: { strategy: string; count: number; ruleLabels: string[] }[];
    skipped?: Record<string, number>;
  };
  const pct = totals.total ? (100 * totals.done) / totals.total : 0;
  const active = ["queued", "running"].includes(run.status);
  const failed = (totals.status.failed ?? 0) + (totals.status.interrupted ?? 0);
  return (
    <div className="space-y-5">
      <Link to="/validation" className="inline-flex items-center gap-1 text-sm text-muted-foreground hover:text-foreground">
        <ChevronLeft className="size-4" />
        {t("nav.runs")}
      </Link>
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <RunStatusBadge status={run.status} />
            <Badge variant={run.mode === "production" ? "primary" : "neutral"}>{t(`enum.runMode.${run.mode}`)}</Badge>
            {run.batchLabel ? <code className="text-xs text-muted-foreground">{run.batchLabel}</code> : null}
          </div>
          <h1 className="mt-2 text-[22px] font-semibold tracking-[-0.02em]">{run.name}</h1>
          <p className="mt-1 text-sm text-muted-foreground">
            {plan.route?.strategy ? <StrategyChip strategy={plan.route.strategy} /> : plan.route?.playbookName} · {fmtDate(run.createdAt)} ·{" "}
            {run.requestedBy.replace(/^user:/, "")}
          </p>
        </div>
        {can.analyze ? (
          <div className="flex gap-2">
            {failed && !active ? (
              <Button variant="outline" loading={retry.isPending} onClick={() => retry.mutate()}>
                <RotateCw />
                {t("runs.retry")}
              </Button>
            ) : null}
            {active ? (
              <Button variant="danger" onClick={() => setConfirmCancel(true)}>
                <Ban />
                {t("runs.cancel")}
              </Button>
            ) : null}
          </div>
        ) : null}
      </div>
      {plan.model?.substituted ? (
        <Callout tone="info" icon={FlaskConical}>
          {t("runs.substitution", { requested: plan.model.requested, executed: plan.model.executed, reason: plan.model.reason ?? "" })}
        </Callout>
      ) : null}
      {run.error ? (
        <Callout tone="warning" title={t("runs.budgetHit")}>
          {run.error}
        </Callout>
      ) : null}
      <Card>
        <CardContent className="flex flex-wrap items-center gap-x-10 gap-y-5 pt-5">
          <div className="flex items-center gap-4">
            <Ring pct={pct} />
            <Stat label={t("runs.col.progress")} value={`${Math.round(pct)}%`} sub={`${totals.done} / ${totals.total}`} />
          </div>
          <Stat
            label={t("enum.jobStatus.running")}
            value={fmtNumber(totals.status.running ?? 0)}
            sub={`${totals.status.queued ?? 0} queued`}
          />
          <Stat label={t("wizard.review.tokens")} value={fmtCompact(totals.usage.tokens)} sub={`${fmtNumber(totals.usage.calls)} calls`} />
          <Stat label={t("dashboard.leaderboard.latency")} value={fmtDuration(totals.usage.avgMs)} sub={t("common.perFinding")} />
          {totals.escalated ? (
            <Stat label="Escalated" value={totals.escalated} sub={t("runs.escalated", { count: totals.escalated })} />
          ) : null}
          {totals.skippedWrites ? (
            <Stat label="Human kept" value={totals.skippedWrites} sub={t("runs.skippedWrites", { count: totals.skippedWrites })} />
          ) : null}
          <div className="min-w-[16rem] flex-1">
            <OutcomeBar outcomes={totals.outcomes} withLegend />
          </div>
        </CardContent>
      </Card>
      {Object.keys(totals.strategies).length > 1 || plan.byStrategy?.length ? (
        <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
          {(plan.byStrategy ?? []).map((s) => (
            <Card key={s.strategy} className="p-4">
              <div className="flex items-center justify-between gap-2">
                <StrategyChip strategy={s.strategy} />
                <span className="text-xs text-muted-foreground tabular">{s.count} findings</span>
              </div>
              <div className="mt-1 truncate text-xs text-subtle-foreground">{s.ruleLabels.join(" · ")}</div>
              <OutcomeBar outcomes={totals.strategies[s.strategy] ?? {}} className="mt-3" />
            </Card>
          ))}
        </div>
      ) : null}
      <Card>
        <CardHeader>
          <CardTitle>{t("runs.jobs")}</CardTitle>
          <Segmented<typeof status>
            size="sm"
            value={status}
            onValueChange={setStatus}
            options={(["all", "running", "queued", "succeeded", "failed"] as const).map((s) => ({
              value: s,
              label: s === "all" ? t("common.all") : t(`enum.jobStatus.${s}`),
              count: s === "all" ? totals.total : (totals.status[s] ?? 0),
            }))}
          />
        </CardHeader>
        <CardContent className="overflow-x-auto">
          {jobs.isLoading ? (
            <Skeleton className="h-64" />
          ) : (
            <table className="w-full min-w-[860px] table-fixed text-sm">
              <colgroup>
                <col className="w-8" />
                <col />
                <col className="w-40" />
                <col className="w-48" />
                <col className="w-20" />
                <col className="w-20" />
                <col className="w-36" />
              </colgroup>
              <thead className="text-left text-xs text-muted-foreground">
                <tr>
                  <th className="py-2" />
                  <th className="py-2 font-medium">Finding</th>
                  <th className="py-2 font-medium">Strategy</th>
                  <th className="py-2 font-medium">Outcome</th>
                  <th className="py-2 text-right font-medium">Tokens</th>
                  <th className="py-2 text-right font-medium">Time</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {(jobs.data?.items ?? []).map((j) => {
                  const res = j.result as {
                    outcome?: string | null;
                    confidence?: number;
                    escalateHuman?: boolean;
                    transcriptStored?: boolean;
                    writeSkipped?: string;
                  };
                  const usage = j.usage as { tokens?: number; ms?: number };
                  const fail = j.failure as { message?: string } | null;
                  return (
                    <tr key={j.id} className="border-t border-border/70">
                      <td className="py-2">
                        <JobStatusIcon status={j.status} />
                      </td>
                      <td className="max-w-0 py-2 pr-3">
                        <div className="flex items-center gap-2">
                          <SeverityBadge severity={j.severity} compact />
                          <Link to="/hypotheses/$findingId" params={{ findingId: j.findingId }} className="truncate hover:underline">
                            {j.title}
                          </Link>
                        </div>
                        <div className="truncate pl-7 font-mono text-[11px] text-subtle-foreground">
                          {j.repository} · {j.file}
                        </div>
                        {fail?.message ? <div className="truncate pl-7 text-[11px] text-danger">{fail.message}</div> : null}
                      </td>
                      <td className="py-2 pr-3">
                        <StrategyChip strategy={j.strategy} />
                      </td>
                      <td className="py-2 pr-3">
                        {res.outcome ? (
                          <OutcomeBadge outcome={res.outcome} confidence={res.confidence} />
                        ) : res.writeSkipped ? (
                          <Badge variant="outline">human kept</Badge>
                        ) : (
                          <span className="text-xs text-subtle-foreground">—</span>
                        )}
                        {res.escalateHuman ? (
                          <Badge variant="warning" className="ml-1">
                            escalated
                          </Badge>
                        ) : null}
                      </td>
                      <td className="py-2 text-right text-xs text-muted-foreground tabular">{fmtNumber(usage.tokens)}</td>
                      <td className="py-2 text-right text-xs text-muted-foreground tabular">{fmtDuration(usage.ms)}</td>
                      <td className="py-2 text-right">
                        {res.transcriptStored ? (
                          <Button size="sm" variant="ghost" onClick={() => setJob({ id: j.id, title: j.title })}>
                            <MessagesSquare />
                            {t("finding.transcript")}
                          </Button>
                        ) : null}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </CardContent>
      </Card>
      <TranscriptSheet jobId={job?.id ?? null} title={job?.title} onClose={() => setJob(null)} />
      <Dialog
        open={confirmCancel}
        onOpenChange={setConfirmCancel}
        title={t("runs.cancel")}
        description={t("runs.cancelConfirm")}
        footer={
          <>
            <Button variant="ghost" onClick={() => setConfirmCancel(false)}>
              {t("common.back")}
            </Button>
            <Button variant="danger" loading={cancel.isPending} onClick={() => cancel.mutate()}>
              {t("runs.cancel")}
            </Button>
          </>
        }
      />
    </div>
  );
}
