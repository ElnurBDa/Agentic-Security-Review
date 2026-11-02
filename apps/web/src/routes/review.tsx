import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { createFileRoute, Link } from "@tanstack/react-router";
import { ArrowRight, Check, ExternalLink, Inbox, ShieldAlert, X } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";
import { DispositionBadge, OutcomeBadge, SeverityBadge } from "@/entities";
import { sourceQuery } from "@/features/finding/queries";
import { useCan } from "@/features/session/hooks";
import { api, errorMessage, unwrap } from "@/shared/api/client";
import { qk } from "@/shared/api/keys";
import { cn } from "@/shared/lib/cn";
import { fmtRelative } from "@/shared/lib/format";
import { useHotkey } from "@/shared/lib/hooks";
import {
  Badge,
  Button,
  Callout,
  Card,
  CardContent,
  Checkbox,
  EmptyState,
  ErrorState,
  Kbd,
  PageHeader,
  Segmented,
  Select,
  Skeleton,
  Textarea,
} from "@/shared/ui";
import { CodeView, JsonView } from "@/shared/ui/code";

export const Route = createFileRoute("/review")({ component: Review });

type Kind = "approval" | "human" | "all";
type Decision = "refuted_fp" | "supported_tp" | "inconclusive" | "hardening";
const RESOLUTIONS = ["remediate", "accepted_risk", "deferred", "wont_fix"] as const;

function Review() {
  const { t } = useTranslation();
  const can = useCan();
  const qc = useQueryClient();
  const [kind, setKind] = useState<Kind>("all");
  const [cursor, setCursor] = useState(0);
  const [picked, setPicked] = useState<Set<string>>(new Set());
  const [note, setNote] = useState("");
  const [resolution, setResolution] = useState("none");
  const q = useQuery({ queryKey: qk.review.queue(kind), queryFn: () => unwrap(api.api.review.queue.get({ query: { kind, limit: 300 } })) });
  const policy = useQuery({ queryKey: qk.disposition.policy, queryFn: () => unwrap(api.api.disposition.policy.get()) });
  const items = useMemo(() => q.data ?? [], [q.data]);
  const cur = items[Math.min(cursor, items.length - 1)];
  const src = useQuery({ ...sourceQuery(cur?.finding.id ?? ""), enabled: !!cur });
  // biome-ignore lint/correctness/useExhaustiveDependencies: deliberately reset the cursor and picks when the tab changes
  useEffect(() => {
    setCursor(0);
    setPicked(new Set());
  }, [kind]);
  const done = () => {
    setNote("");
    setResolution("none");
    void qc.invalidateQueries({ queryKey: ["review"] });
    void qc.invalidateQueries({ queryKey: ["dashboard"] });
    void qc.invalidateQueries({ queryKey: ["finding"] });
    void qc.invalidateQueries({ queryKey: ["hypotheses"] });
  };
  const decide = useMutation({
    mutationFn: ({ id, approve }: { id: string; approve: boolean }) =>
      approve
        ? unwrap(api.api.review.actions({ id }).approve.post({ note: note || undefined }))
        : unwrap(api.api.review.actions({ id }).reject.post({ note: note || undefined })),
    onSuccess: (r) => {
      toast.success(t(`enum.dispositionState.${r.state as "approved"}`));
      done();
    },
    onError: (e) => toast.error(errorMessage(e)),
  });
  const bulk = useMutation({
    mutationFn: (approve: boolean) =>
      unwrap(api.api.review.bulk.post({ ids: [...picked], decision: approve ? "approve" : "reject", note: note || undefined })),
    onSuccess: (r) => {
      const ok = r.results.filter((x) => x.ok).length;
      toast.success(`${ok} / ${r.results.length}`);
      setPicked(new Set());
      done();
    },
    onError: (e) => toast.error(errorMessage(e)),
  });
  const decideHuman = useMutation({
    mutationFn: (outcome: Decision) => {
      if (!cur) throw new Error("no finding selected");
      const ev = ((cur.verdict.evidence as { file: string; line?: number }[] | null) ?? []).filter((e) => e?.file).map((e) => ({ file: e.file, line: e.line }));
      const evidence = ev.length || !cur.finding.file ? ev : [{ file: cur.finding.file, line: cur.finding.line ?? undefined }];
      const valid = outcome === "supported_tp" || outcome === "hardening";
      return unwrap(
        api.api.review.findings({ findingId: cur.finding.id }).decide.post({
          outcome,
          rationale: note.trim(),
          resolution: valid && resolution !== "none" ? (resolution as "remediate") : null,
          evidence,
        }),
      );
    },
    onSuccess: () => {
      toast.success(t("review.decide.recorded"));
      done();
    },
    onError: (e) => toast.error(errorMessage(e)),
  });
  const submitDecision = (outcome: Decision) => {
    if (!note.trim()) return toast.error(t("review.decide.needReason"));
    decideHuman.mutate(outcome);
  };
  const actionable = cur && ["awaiting_approval", "queued_review"].includes(cur.action.state) && can.analyze;
  useHotkey("j", () => setCursor((c) => Math.min(c + 1, items.length - 1)));
  useHotkey("k", () => setCursor((c) => Math.max(c - 1, 0)));
  useHotkey("a", () => {
    if (cur && cur.action.state === "awaiting_approval" && can.analyze) decide.mutate({ id: cur.action.id, approve: true });
  });
  useHotkey("r", () => {
    if (actionable) decide.mutate({ id: cur.action.id, approve: false });
  });
  const live = policy.data?.effectiveLive;

  return (
    <div className="space-y-4">
      <PageHeader
        title={t("review.title")}
        description={t("review.subtitle")}
        actions={
          <span className="hidden items-center gap-1 text-xs text-muted-foreground md:flex">
            <Kbd>j</Kbd>
            <Kbd>k</Kbd>
            <Kbd>a</Kbd>
            <Kbd>r</Kbd>
          </span>
        }
      />
      {live ? (
        <Callout tone="danger" icon={ShieldAlert}>
          {t("review.liveWarning")}
        </Callout>
      ) : null}
      <div className="flex flex-wrap items-center gap-2">
        <Segmented<Kind>
          value={kind}
          onValueChange={setKind}
          options={[
            { value: "approval", label: t("review.approvals") },
            { value: "human", label: t("review.human") },
            { value: "all", label: t("review.all") },
          ]}
        />
        {picked.size && can.analyze ? (
          <div className="ml-auto flex gap-2">
            {kind !== "human" ? (
              <Button size="sm" variant="primary" loading={bulk.isPending} onClick={() => bulk.mutate(true)}>
                <Check />
                {t("review.bulkApprove", { count: picked.size })}
              </Button>
            ) : null}
            <Button size="sm" variant="outline" loading={bulk.isPending} onClick={() => bulk.mutate(false)}>
              <X />
              {t("review.bulkReject", { count: picked.size })}
            </Button>
          </div>
        ) : null}
      </div>
      {q.isError ? (
        <ErrorState error={q.error} onRetry={() => q.refetch()} />
      ) : q.isLoading ? (
        <Skeleton className="h-96" />
      ) : !items.length ? (
        <EmptyState icon={Inbox} title={t("review.empty.title")} body={t("review.empty.body")} />
      ) : (
        <div className="grid gap-4 lg:h-[calc(100dvh-11rem)] lg:grid-cols-[minmax(0,26rem)_minmax(0,1fr)]">
          <Card className="overflow-hidden lg:h-full lg:min-h-0">
            <div
              className="max-h-[75dvh] divide-y divide-border/70 overflow-y-auto lg:h-full lg:max-h-none"
              role="listbox"
              tabIndex={0}
              aria-label={t("review.title")}
              aria-activedescendant={cur ? `rq-${cur.action.id}` : undefined}
            >
              {items.map((it, i) => (
                <div
                  key={it.action.id}
                  id={`rq-${it.action.id}`}
                  role="option"
                  tabIndex={-1}
                  aria-selected={i === cursor}
                  className={cn(
                    "flex cursor-pointer items-start gap-3 px-3 py-2.5",
                    i === cursor ? "bg-primary-soft/50" : "hover:bg-surface-2/60",
                  )}
                  onClick={() => setCursor(i)}
                  onKeyDown={() => {}}
                >
                  <Checkbox
                    checked={picked.has(it.action.id)}
                    onCheckedChange={() =>
                      setPicked((p) => {
                        const n = new Set(p);
                        if (n.has(it.action.id)) n.delete(it.action.id);
                        else n.add(it.action.id);
                        return n;
                      })
                    }
                    aria-label="Select"
                  />
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-1.5">
                      <SeverityBadge severity={it.finding.severity} compact />
                      <span className="truncate text-[13px] font-medium">{it.finding.title}</span>
                    </div>
                    <div className="mt-1 flex flex-wrap items-center gap-1.5 text-[11px] text-muted-foreground">
                      <OutcomeBadge outcome={it.verdict.outcome} confidence={it.verdict.confidence} />
                      <DispositionBadge state={it.action.state} />
                      <span className="font-mono">{it.repository}</span>
                    </div>
                  </div>
                  <time className="shrink-0 text-[11px] text-subtle-foreground tabular">{fmtRelative(it.action.createdAt)}</time>
                </div>
              ))}
            </div>
          </Card>
          {cur ? (
            <Card className="min-w-0 lg:h-full lg:min-h-0 lg:overflow-y-auto">
              <CardContent className="space-y-4 pt-5">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <SeverityBadge severity={cur.finding.severity} />
                      <Badge variant="outline">{cur.action.source}</Badge>
                      <DispositionBadge state={cur.action.state} />
                    </div>
                    <h2 className="mt-2 text-lg font-semibold">{cur.finding.title}</h2>
                    <p className="font-mono text-xs text-muted-foreground">
                      {cur.repository} · {cur.finding.file}
                      {cur.finding.line ? `:${cur.finding.line}` : ""}
                    </p>
                  </div>
                  <Button asChild size="sm" variant="outline">
                    <Link to="/hypotheses/$findingId" params={{ findingId: cur.finding.id }}>
                      <ExternalLink />
                      {t("review.openFinding")}
                    </Link>
                  </Button>
                </div>
                <div className="rounded-lg border border-border p-3">
                  <div className="flex items-center gap-2">
                    <OutcomeBadge outcome={cur.verdict.outcome} confidence={cur.verdict.confidence} by="ai" />
                  </div>
                  <p className="mt-2 text-sm leading-relaxed whitespace-pre-wrap">{cur.verdict.reasoning}</p>
                  {(cur.verdict.evidence as { file: string; line?: number }[] | null)?.length ? (
                    <ul className="mt-2 flex flex-wrap gap-1.5">
                      {(cur.verdict.evidence as { file: string; line?: number }[]).map((c, i) => (
                        <li key={i} className="rounded bg-surface-2 px-1.5 py-0.5 font-mono text-[11px] text-muted-foreground">
                          {c.file}
                          {c.line ? `:${c.line}` : ""}
                        </li>
                      ))}
                    </ul>
                  ) : null}
                </div>
                {src.isLoading ? (
                  <Skeleton className="h-40" />
                ) : src.data?.available && src.data.windows.length ? (
                  <div className="space-y-2">
                    <div className="flex items-center gap-2 text-xs font-medium text-muted-foreground">
                      {t("review.code")}
                      {src.data.revision.status ? (
                        <Badge variant={src.data.revision.status === "pinned" ? "success" : src.data.revision.status === "unpinned" ? "danger" : "warning"}>
                          {t(`finding.revisionStatus.${src.data.revision.status as "pinned"}`)}
                        </Badge>
                      ) : null}
                    </div>
                    {src.data.windows.map((win, i) => {
                      const lines = [
                        ...((cur.verdict.evidence as { file: string; line?: number }[] | null) ?? [])
                          .filter((c) => c.file === win.file && c.line)
                          .map((c) => c.line as number),
                        ...(win.file === cur.finding.file && cur.finding.line ? [cur.finding.line] : []),
                      ];
                      return (
                        <div key={i} className="space-y-1">
                          <div className="font-mono text-[11px] text-muted-foreground">
                            {win.file}:{win.fromLine}–{win.toLine}
                          </div>
                          <CodeView
                            code={win.text
                              .split("\n")
                              .map((l) => l.replace(/^\d+: /, ""))
                              .join("\n")}
                            file={win.file}
                            fromLine={win.fromLine}
                            highlight={lines}
                            maxHeight="20rem"
                          />
                        </div>
                      );
                    })}
                  </div>
                ) : null}
                <div className="grid gap-3 sm:grid-cols-2">
                  <div className="rounded-lg bg-surface-2 p-3 text-sm">
                    <div className="text-xs text-muted-foreground">
                      {t("review.requested")} <ArrowRight className="inline size-3" /> {t("review.effective")}
                    </div>
                    <div className="mt-1">
                      {t(`enum.dispositionAction.${cur.action.requested as "auto_close"}`)}{" "}
                      <ArrowRight className="inline size-3 text-subtle-foreground" />{" "}
                      <span className="font-medium">{t(`enum.dispositionAction.${cur.action.effective as "auto_close"}`)}</span>
                    </div>
                  </div>
                  <div className="rounded-lg bg-surface-2 p-3 text-sm">
                    <div className="text-xs text-muted-foreground">{t("review.rails")}</div>
                    <div className="mt-1 flex flex-wrap gap-1">
                      {cur.action.rails.length
                        ? cur.action.rails.map((r, i) => (
                            <span key={i} title={r.detail} className="rounded border border-border bg-surface px-1.5 font-mono text-[11px]">
                              {r.rail}
                            </span>
                          ))
                        : "—"}
                    </div>
                  </div>
                </div>
                {(cur.action.plan as { request?: unknown }).request ? (
                  <details open>
                    <summary className="cursor-pointer text-sm font-medium">{t("review.request")}</summary>
                    <div className="mt-2">
                      <JsonView value={(cur.action.plan as { request?: unknown }).request} />
                    </div>
                  </details>
                ) : (
                  <p className="text-sm text-muted-foreground">{(cur.action.plan as { reason?: string }).reason}</p>
                )}
                {cur.action.decisionNote ? (
                  <Callout tone="info" title={cur.action.decidedBy ?? undefined}>
                    {cur.action.decisionNote}
                  </Callout>
                ) : null}
                {actionable ? (
                  <div className="space-y-3 border-t border-border pt-4">
                    <Textarea
                      placeholder={cur.action.state === "queued_review" ? t("review.decide.rationale") : t("review.note")}
                      value={note}
                      onChange={(e) => setNote(e.target.value)}
                      className="min-h-14"
                    />
                    {cur.action.state === "queued_review" ? (
                      <div className="space-y-2">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="text-xs font-medium text-muted-foreground">{t("review.decide.heading")}</span>
                          <Button size="sm" variant={live ? "danger" : "primary"} disabled={!note.trim()} loading={decideHuman.isPending} onClick={() => submitDecision("refuted_fp")}>
                            {t("review.decide.fp")}
                          </Button>
                          <Button size="sm" variant="outline" disabled={!note.trim()} loading={decideHuman.isPending} onClick={() => submitDecision("supported_tp")}>
                            {t("review.decide.tp")}
                          </Button>
                          <Button size="sm" variant="outline" disabled={!note.trim()} loading={decideHuman.isPending} onClick={() => submitDecision("inconclusive")}>
                            {t("review.decide.suspicious")}
                          </Button>
                          <Button size="sm" variant="outline" disabled={!note.trim()} loading={decideHuman.isPending} onClick={() => submitDecision("hardening")}>
                            {t("review.decide.hardening")}
                          </Button>
                          <Select
                            value={resolution}
                            onValueChange={setResolution}
                            options={[{ value: "none", label: t("review.decide.resolution") }, ...RESOLUTIONS.map((r) => ({ value: r, label: t(`enum.resolution.${r}`) }))]}
                          />
                        </div>
                        <p className="text-xs text-muted-foreground">{live ? t("review.decide.liveHint") : t("review.decide.shadowHint")}</p>
                        <Button size="sm" variant="ghost" loading={decide.isPending} onClick={() => decide.mutate({ id: cur.action.id, approve: false })}>
                          <X />
                          {t("review.reject")}
                        </Button>
                      </div>
                    ) : (
                      <div className="flex flex-wrap gap-2">
                        <Button
                          variant={live ? "danger" : "primary"}
                          loading={decide.isPending}
                          onClick={() => decide.mutate({ id: cur.action.id, approve: true })}
                        >
                          <Check />
                          {live ? t("review.approveLive", { source: cur.action.source }) : t("review.approveShadow")}
                        </Button>
                        <Button variant="outline" loading={decide.isPending} onClick={() => decide.mutate({ id: cur.action.id, approve: false })}>
                          <X />
                          {t("review.reject")}
                        </Button>
                      </div>
                    )}
                  </div>
                ) : null}
              </CardContent>
            </Card>
          ) : null}
        </div>
      )}
    </div>
  );
}
