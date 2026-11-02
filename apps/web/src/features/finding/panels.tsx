/** Panels of the hypothesis page — parity with the analyst workspace (docs/analyst-workflow.md). */
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { AlertTriangle, ArrowDown, CheckCircle2, CircleDot, GitCommitHorizontal, MessagesSquare, ShieldAlert, Target } from "lucide-react";
import { type ReactNode, useState } from "react";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";
import { DispositionBadge, JobStatusIcon, OutcomeBadge, StrategyChip, ToolChip } from "@/entities";
import { useCan } from "@/features/session/hooks";
import { TranscriptSheet } from "@/features/validation/transcript";
import { ApiError, api, errorMessage, unwrap } from "@/shared/api/client";
import { cn } from "@/shared/lib/cn";
import { fmtDate, fmtDuration, fmtNumber, fmtRelative, shortSha } from "@/shared/lib/format";
import {
  Badge,
  Button,
  Callout,
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  EmptyState,
  ErrorState,
  FieldHint,
  Label,
  Select,
  Skeleton,
  Textarea,
} from "@/shared/ui";
import { CodeView, JsonView } from "@/shared/ui/code";
import { activityQuery, sourceQuery, type Workspace } from "./queries";

const Row = ({ k, v }: { k: ReactNode; v: ReactNode }) => (
  <div className="grid grid-cols-[9rem_minmax(0,1fr)] gap-3 py-1.5 text-sm">
    <dt className="text-muted-foreground">{k}</dt>
    <dd className="min-w-0 break-words">{v}</dd>
  </div>
);

// ─── overview ──────────────────────────────────────────────────────────────────
export function OverviewPanel({ w }: { w: Workspace }) {
  const { t } = useTranslation();
  const latest = w.scannerFindings[0];
  return (
    <div className="grid gap-4 xl:grid-cols-2">
      <Card>
        <CardHeader>
          <CardTitle>{t("finding.hypothesis")}</CardTitle>
        </CardHeader>
        <CardContent>
          <dl className="divide-y divide-border/70">
            <Row k="Category" v={w.finding.category ?? "—"} />
            <Row
              k="CWE"
              v={
                w.finding.cwe ? (
                  <a
                    className="font-mono text-link hover:underline"
                    href={`https://cwe.mitre.org/data/definitions/${w.finding.cwe.replace("CWE-", "")}.html`}
                    target="_blank"
                    rel="noreferrer"
                  >
                    {w.finding.cwe}
                  </a>
                ) : (
                  "—"
                )
              }
            />
            <Row
              k="Location"
              v={
                <span className="font-mono text-[13px]">
                  {w.finding.primaryLocation?.file ?? w.finding.primaryLocation?.purl ?? "—"}
                  {w.finding.primaryLocation?.line ? `:${w.finding.primaryLocation.line}` : ""}
                </span>
              }
            />
            {w.finding.primaryLocation?.sink ? (
              <Row k="Sink" v={<code className="text-[12.5px]">{w.finding.primaryLocation.sink}</code>} />
            ) : null}
            <Row
              k="Seen by"
              v={
                <div className="flex flex-wrap gap-1">
                  {[...new Set(w.scannerFindings.map((s) => s.tool).filter(Boolean))].map((x) => (
                    <ToolChip key={x} tool={x!} />
                  ))}
                </div>
              }
            />
            <Row k="First / last seen" v={`${fmtDate(w.finding.firstSeenAt)} → ${fmtRelative(w.finding.lastSeenAt)}`} />
            <Row k="Lifecycle" v={<Badge>{w.finding.lifecycleStatus}</Badge>} />
            <Row k="Fingerprint" v={<code className="text-xs text-muted-foreground">{w.finding.fingerprint.slice(0, 24)}…</code>} />
          </dl>
        </CardContent>
      </Card>
      <div className="space-y-4">
        <Card>
          <CardHeader>
            <CardTitle>{t("finding.scannerSays")}</CardTitle>
            <Badge variant="warning">
              <AlertTriangle />
              {t("finding.untrusted")}
            </Badge>
          </CardHeader>
          <CardContent>
            {latest ? (
              <>
                <p className="rounded-lg bg-surface-2 p-3 text-sm whitespace-pre-wrap text-muted-foreground">{latest.message ?? "—"}</p>
                <dl className="mt-2 divide-y divide-border/70">
                  <Row k="Rule" v={<code className="text-xs">{latest.toolRuleId ?? "—"}</code>} />
                  <Row k="Raw severity" v={latest.severityRaw ?? "—"} />
                  {latest.vulnerability ? (
                    <Row
                      k="Advisory"
                      v={
                        <span>
                          <span className="font-mono">{latest.vulnerability.externalId}</span> · CVSS{" "}
                          {latest.vulnerability.cvssScore ?? "—"}
                          <span className="block text-xs text-muted-foreground">{latest.vulnerability.summary}</span>
                        </span>
                      }
                    />
                  ) : null}
                </dl>
              </>
            ) : (
              <p className="text-sm text-muted-foreground">—</p>
            )}
          </CardContent>
        </Card>
        <Card>
          <CardHeader>
            <CardTitle>{t("finding.revision")}</CardTitle>
          </CardHeader>
          <CardContent className="space-y-2">
            {w.revision.scannedCommit ? (
              <Row
                k={t("finding.scannedCommit")}
                v={
                  <code className="text-xs">
                    {shortSha(w.revision.scannedCommit)}
                    {w.revision.scannedBranch ? ` · ${w.revision.scannedBranch}` : ""}
                  </code>
                }
              />
            ) : (
              <Callout tone="warning">{t("finding.unknownCommit")}</Callout>
            )}
            {w.stale ? <Callout tone="info">Not seen in the latest scan of this repository — possibly fixed.</Callout> : null}
            {w.sourceTriage.length ? (
              <div className="pt-1">
                <div className="mb-1 text-xs font-medium text-muted-foreground">{t("finding.sourceState")}</div>
                {w.sourceTriage.map((s, i) => (
                  <p key={i} className="text-sm">
                    <span className="rounded border border-dashed border-border-strong px-1 text-xs">{s.label}</span>{" "}
                    <span className="text-xs text-muted-foreground">
                      {s.tool} — {s.note}
                    </span>
                  </p>
                ))}
              </div>
            ) : null}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}

// ─── evidence: trace + source ─────────────────────────────────────────────────
const ROLE_ICON = { source: CircleDot, passthrough: ArrowDown, sink: Target, unknown: CircleDot } as const;

function TraceTimeline({
  nodes,
  onPick,
}: {
  nodes: { role: string; file?: string; line?: number; snippet?: string; note?: string }[];
  onPick(file?: string, line?: number): void;
}) {
  return (
    <ol className="relative space-y-2 before:absolute before:top-3 before:bottom-3 before:left-[11px] before:w-px before:bg-border">
      {nodes.map((n, i) => {
        const Icon = ROLE_ICON[n.role as keyof typeof ROLE_ICON] ?? CircleDot;
        return (
          <li key={i} className="relative flex gap-3">
            <span
              className={cn(
                "relative z-10 grid size-6 shrink-0 place-items-center rounded-full border bg-surface",
                n.role === "sink"
                  ? "border-primary text-primary"
                  : n.role === "source"
                    ? "border-chart-2 text-chart-2"
                    : "border-border text-muted-foreground",
              )}
            >
              <Icon className="size-3.5" />
            </span>
            <button
              type="button"
              onClick={() => onPick(n.file, n.line)}
              className="min-w-0 flex-1 rounded-lg border border-border bg-surface px-3 py-2 text-left hover:border-border-strong"
            >
              <div className="flex items-center gap-2 text-xs">
                <span className="font-semibold capitalize">{n.role}</span>
                <span className="truncate font-mono text-muted-foreground">
                  {n.file}
                  {n.line ? `:${n.line}` : ""}
                </span>
              </div>
              {n.snippet ? <code className="mt-1 block truncate font-mono text-[12px] text-foreground/85">{n.snippet}</code> : null}
            </button>
          </li>
        );
      })}
    </ol>
  );
}

export function EvidencePanel({ w }: { w: Workspace }) {
  const { t } = useTranslation();
  const src = useQuery(sourceQuery(w.finding.id));
  const [focus, setFocus] = useState<{ file?: string; line?: number } | null>(null);
  const trace = w.traces[0];
  const traceLines = new Map<string, number[]>();
  for (const n of trace?.nodes ?? []) if (n.file && n.line) traceLines.set(n.file, [...(traceLines.get(n.file) ?? []), n.line]);
  const sinkLine = w.finding.primaryLocation?.line ?? undefined;
  const status = src.data?.revision.status;
  return (
    <div className="grid gap-4 xl:grid-cols-[minmax(0,22rem)_minmax(0,1fr)]">
      <Card className="h-fit">
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <GitCommitHorizontal className="size-4" />
            {t("finding.trace")}
          </CardTitle>
          {trace?.tool ? <ToolChip tool={trace.tool} /> : null}
        </CardHeader>
        <CardContent>
          {trace ? (
            <TraceTimeline nodes={trace.nodes} onPick={(file, line) => setFocus({ file, line })} />
          ) : (
            <p className="text-sm text-muted-foreground">{t("finding.noTrace")}</p>
          )}
        </CardContent>
      </Card>
      <Card className="min-w-0">
        <CardHeader>
          <CardTitle>{t("finding.code")}</CardTitle>
          {status ? (
            <Badge variant={status === "pinned" ? "success" : status === "unpinned" ? "danger" : "warning"}>
              {t(`finding.revisionStatus.${status}`)}
              {src.data?.revision.resolvedSha ? ` · ${shortSha(src.data.revision.resolvedSha)}` : ""}
            </Badge>
          ) : null}
        </CardHeader>
        <CardContent className="space-y-3">
          {src.isLoading ? (
            <Skeleton className="h-64" />
          ) : src.isError ? (
            <Callout tone="warning" title={t("finding.codeUnavailable")}>
              {(src.error as ApiError).status === 501 ? "Source evidence is not configured on this server." : errorMessage(src.error)}
            </Callout>
          ) : !src.data?.available ? (
            <Callout tone="warning" title={t("finding.codeUnavailable")}>
              {src.data?.reason}
            </Callout>
          ) : (
            src.data.windows.map((win, i) => (
              <div key={i} className="space-y-1.5">
                <div className="flex flex-wrap items-center gap-2 text-xs">
                  <span className="font-mono text-muted-foreground">
                    {win.file}:{win.fromLine}–{win.toLine}
                  </span>
                  <Badge variant={win.snippetMatch === "exact" ? "success" : win.snippetMatch === "mismatch" ? "danger" : "neutral"}>
                    {win.snippetMatch === "exact"
                      ? "matches the scan"
                      : win.snippetMatch === "mismatch"
                        ? "code changed since the scan"
                        : win.snippetMatch}
                  </Badge>
                </div>
                <CodeView
                  code={win.text
                    .split("\n")
                    .map((l) => l.replace(/^\d+: /, ""))
                    .join("\n")}
                  file={win.file}
                  fromLine={win.fromLine}
                  highlight={[
                    ...(traceLines.get(win.file) ?? []),
                    ...(win.file === w.finding.primaryLocation?.file && sinkLine ? [sinkLine] : []),
                  ]}
                  focus={focus?.file === win.file ? focus.line : undefined}
                />
              </div>
            ))
          )}
          {src.data?.missing.length ? (
            <div className="text-xs text-muted-foreground">
              <span className="font-medium">{t("finding.windowsMissing")}:</span>{" "}
              {src.data.missing.map((m) => `${m.file} (${m.reason})`).join(" · ")}
            </div>
          ) : null}
        </CardContent>
      </Card>
    </div>
  );
}

// ─── AI assessments ────────────────────────────────────────────────────────────
export function AssessmentsPanel({ w }: { w: Workspace }) {
  const { t } = useTranslation();
  const [jobId, setJobId] = useState<string | null>(null);
  if (!w.aiAssessments.length) return <EmptyState icon={MessagesSquare} title={t("finding.noAssessments")} />;
  return (
    <div className="space-y-3">
      {w.aiAssessments.map((a) => (
        <Card key={a.id} className={cn(a.superseded && "opacity-70")}>
          <CardHeader>
            <div className="flex flex-wrap items-center gap-2">
              <OutcomeBadge outcome={a.outcome} confidence={a.confidence} />
              <StrategyChip strategy={a.strategy} />
              <span className="text-xs text-muted-foreground">
                {a.model}
                {a.mock ? " · MOCK" : ""} · {fmtRelative(a.createdAt)}
              </span>
            </div>
            {a.jobId && a.transcriptStored ? (
              <Button size="sm" variant="outline" onClick={() => setJobId(a.jobId)}>
                <MessagesSquare />
                {t("finding.transcript")}
              </Button>
            ) : null}
          </CardHeader>
          <CardContent className="space-y-3">
            <p className="text-sm leading-relaxed whitespace-pre-wrap">{a.reasoning}</p>
            {a.evidence.length ? (
              <div>
                <div className="mb-1 text-xs font-medium text-muted-foreground">{t("finding.evidence")}</div>
                <ul className="flex flex-wrap gap-1.5">
                  {a.evidence.map((c, i) => (
                    <li
                      key={i}
                      className="rounded-md bg-surface-2 px-1.5 py-0.5 font-mono text-[11px] text-muted-foreground"
                      title={c.note}
                    >
                      {c.file}
                      {c.line ? `:${c.line}` : ""}
                    </li>
                  ))}
                </ul>
              </div>
            ) : null}
            {a.limitations.length ? (
              <Callout tone="warning" title={t("finding.limitations")}>
                <ul className="list-disc space-y-0.5 pl-4">
                  {a.limitations.map((l, i) => (
                    <li key={i}>{l}</li>
                  ))}
                </ul>
              </Callout>
            ) : null}
          </CardContent>
        </Card>
      ))}
      <TranscriptSheet jobId={jobId} title={w.finding.title} onClose={() => setJobId(null)} />
    </div>
  );
}

// ─── human decision ────────────────────────────────────────────────────────────
const OUTCOMES = ["supported_tp", "hardening", "refuted_fp", "inconclusive"] as const;
const RESOLUTIONS = ["remediate", "accepted_risk", "deferred", "wont_fix"] as const;

export function DecisionPanel({ w }: { w: Workspace }) {
  const { t } = useTranslation();
  const can = useCan();
  const qc = useQueryClient();
  const [outcome, setOutcome] = useState<(typeof OUTCOMES)[number]>(
    (w.decision?.outcome as (typeof OUTCOMES)[number] | undefined) ?? "refuted_fp",
  );
  const [resolution, setResolution] = useState<string>("none");
  const [rationale, setRationale] = useState("");
  const [evidence, setEvidence] = useState(
    w.finding.primaryLocation?.file
      ? `${w.finding.primaryLocation.file}${w.finding.primaryLocation.line ? `:${w.finding.primaryLocation.line}` : ""}`
      : "",
  );
  const valid = outcome === "supported_tp" || outcome === "hardening";
  const save = useMutation({
    mutationFn: () =>
      unwrap(
        api.api.findings({ id: w.finding.id }).decision.post({
          // the analyst route's body schema is built with .map(t.Literal) (types as never) — values are validated server-side
          outcome: outcome as never,
          resolution: valid && resolution !== "none" ? (resolution as never) : null,
          rationale,
          evidence: evidence
            .split("\n")
            .map((l) => l.trim())
            .filter(Boolean)
            .map((l) => {
              const m = /^(.+?)(?::(\d+))?(?:\s+(.*))?$/.exec(l)!;
              return { file: m[1]!, line: m[2] ? Number(m[2]) : undefined, note: m[3] };
            }),
          commitSha: w.revision.scannedCommit,
          expectedCurrentId: w.currentDecisionId,
        }),
      ),
    onSuccess: () => {
      toast.success(t("common.saved"));
      setRationale("");
      void qc.invalidateQueries({ queryKey: ["finding", w.finding.id] });
      void qc.invalidateQueries({ queryKey: ["hypotheses"] });
    },
    onError: (e) => toast.error(e instanceof ApiError && e.status === 409 ? t("finding.decision.conflict") : errorMessage(e)),
  });
  return (
    <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_minmax(0,1fr)]">
      <Card>
        <CardHeader>
          <CardTitle>{t("finding.decision.title")}</CardTitle>
        </CardHeader>
        <CardContent>
          {w.decision ? (
            <div className="space-y-2">
              <div className="flex flex-wrap items-center gap-2">
                <OutcomeBadge outcome={w.decision.outcome} by="human" />
                {w.decision.resolutionLabel ? <Badge>{w.decision.resolutionLabel}</Badge> : null}
                <span className="text-xs text-muted-foreground">
                  {w.decision.actor} · {fmtRelative(w.decision.createdAt)}
                </span>
              </div>
              <p className="text-sm whitespace-pre-wrap">{w.decision.rationale}</p>
            </div>
          ) : (
            <p className="text-sm text-muted-foreground">{t("finding.decision.none")}</p>
          )}
          {can.analyze ? (
            <form
              className="mt-5 space-y-3 border-t border-border pt-4"
              onSubmit={(e) => {
                e.preventDefault();
                save.mutate();
              }}
            >
              <div className="grid gap-3 sm:grid-cols-2">
                <div className="space-y-1.5">
                  <Label>{t("finding.decision.outcome")}</Label>
                  <Select
                    value={outcome}
                    onValueChange={(v) => setOutcome(v as never)}
                    options={OUTCOMES.map((o) => ({ value: o, label: t(`enum.outcomeLong.${o}`) }))}
                  />
                </div>
                <div className="space-y-1.5">
                  <Label>{t("finding.decision.resolution")}</Label>
                  <Select
                    disabled={!valid}
                    value={resolution}
                    onValueChange={setResolution}
                    options={[{ value: "none", label: "—" }, ...RESOLUTIONS.map((r) => ({ value: r, label: t(`enum.resolution.${r}`) }))]}
                  />
                </div>
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="rationale">{t("finding.decision.rationale")}</Label>
                <Textarea id="rationale" required value={rationale} onChange={(e) => setRationale(e.target.value)} />
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="evidence">{t("finding.decision.evidence")}</Label>
                <Textarea id="evidence" className="font-mono text-xs" value={evidence} onChange={(e) => setEvidence(e.target.value)} />
                <FieldHint>{t("finding.decision.evidenceHelp")}</FieldHint>
              </div>
              <Button type="submit" variant="primary" loading={save.isPending} disabled={!rationale.trim()}>
                <CheckCircle2 />
                {t("finding.decision.record")}
              </Button>
            </form>
          ) : null}
        </CardContent>
      </Card>
      <Card>
        <CardHeader>
          <CardTitle>{t("finding.decision.history")}</CardTitle>
        </CardHeader>
        <CardContent>
          {!w.history.length ? (
            <p className="text-sm text-muted-foreground">—</p>
          ) : (
            <ol className="space-y-3">
              {w.history.map((h) => (
                <li key={h.id} className={cn("rounded-lg border border-border p-3", !h.current && "opacity-70")}>
                  <div className="flex flex-wrap items-center gap-2 text-xs">
                    <OutcomeBadge outcome={h.outcome} by="human" />
                    {h.resolutionLabel ? <Badge>{h.resolutionLabel}</Badge> : null}
                    <span className="text-muted-foreground">{h.actor ?? h.origin}</span>
                    {h.legacySourceState ? <Badge variant="outline">legacy import</Badge> : null}
                    <span className="ml-auto text-subtle-foreground">{fmtDate(h.createdAt)}</span>
                  </div>
                  {h.rationale ? <p className="mt-1.5 text-sm text-muted-foreground">{h.rationale}</p> : null}
                </li>
              ))}
            </ol>
          )}
        </CardContent>
      </Card>
    </div>
  );
}

// ─── activity ──────────────────────────────────────────────────────────────────
export function ActivityPanel({ findingId }: { findingId: string }) {
  const { t } = useTranslation();
  const q = useQuery(activityQuery(findingId));
  const [jobId, setJobId] = useState<string | null>(null);
  if (q.isLoading) return <Skeleton className="h-48" />;
  if (q.isError) return <ErrorState error={q.error} onRetry={() => q.refetch()} />;
  const d = q.data!;
  return (
    <div className="grid gap-4 xl:grid-cols-2">
      <Card>
        <CardHeader>
          <CardTitle>{t("finding.jobs")}</CardTitle>
        </CardHeader>
        <CardContent>
          {!d.jobs.length ? (
            <p className="text-sm text-muted-foreground">—</p>
          ) : (
            <ul className="divide-y divide-border/70">
              {d.jobs.map((j) => {
                const cfg = j.config as { strategy?: string; model?: string; mode?: string };
                const res = j.result as { outcome?: string | null; transcriptStored?: boolean };
                const usage = j.usage as { tokens?: number; ms?: number };
                return (
                  <li key={j.id} className="flex flex-wrap items-center gap-2 py-2 text-sm">
                    <JobStatusIcon status={j.status} />
                    <StrategyChip strategy={cfg.strategy} />
                    <OutcomeBadge outcome={res.outcome} />
                    <span className="text-xs text-muted-foreground">
                      {cfg.mode ?? "single"} · {cfg.model} · {fmtNumber(usage.tokens)} tok · {fmtDuration(usage.ms)}
                    </span>
                    {res.transcriptStored ? (
                      <Button size="sm" variant="ghost" className="ml-auto" onClick={() => setJobId(j.id)}>
                        <MessagesSquare />
                        {t("finding.transcript")}
                      </Button>
                    ) : null}
                  </li>
                );
              })}
            </ul>
          )}
        </CardContent>
      </Card>
      <Card>
        <CardHeader>
          <CardTitle>{t("finding.dispositions")}</CardTitle>
        </CardHeader>
        <CardContent>
          {!d.dispositions.length ? (
            <p className="text-sm text-muted-foreground">—</p>
          ) : (
            <ul className="divide-y divide-border/70">
              {d.dispositions.map((x) => (
                <li key={x.id} className="space-y-1 py-2 text-sm">
                  <div className="flex flex-wrap items-center gap-2">
                    <DispositionBadge state={x.state} />
                    <span className="text-xs text-muted-foreground">
                      {t(`enum.dispositionAction.${x.requested as "auto_close"}`)} →{" "}
                      {t(`enum.dispositionAction.${x.effective as "auto_close"}`)}
                    </span>
                    <span className="ml-auto text-xs text-subtle-foreground">{fmtRelative(x.createdAt)}</span>
                  </div>
                  {x.rails.length ? (
                    <div className="flex flex-wrap gap-1">
                      {x.rails.map((r, i) => (
                        <span
                          key={i}
                          className="inline-flex items-center gap-1 rounded bg-surface-2 px-1.5 font-mono text-[11px] text-muted-foreground"
                          title={r.detail}
                        >
                          <ShieldAlert className="size-3" />
                          {r.rail}
                        </span>
                      ))}
                    </div>
                  ) : null}
                </li>
              ))}
            </ul>
          )}
        </CardContent>
      </Card>
      <TranscriptSheet jobId={jobId} onClose={() => setJobId(null)} />
    </div>
  );
}

export function RawPanel({ w }: { w: Workspace }) {
  const { t } = useTranslation();
  return (
    <div className="space-y-3">
      <Callout tone="warning">{t("finding.untrusted")}</Callout>
      {w.scannerFindings.map((s) => (
        <Card key={s.observationId}>
          <CardHeader>
            <div className="flex items-center gap-2">
              <ToolChip tool={s.tool ?? "?"} />
              <code className="text-xs text-muted-foreground">{s.toolRuleId}</code>
            </div>
            <span className="text-xs text-subtle-foreground">
              {fmtDate(s.observedAt)}
              {s.commitSha ? ` · ${shortSha(s.commitSha)}` : ""}
            </span>
          </CardHeader>
          <CardContent>
            {s.raw ? <JsonView value={s.raw} /> : <p className="text-sm text-muted-foreground">—</p>}
            {s.rawTruncated ? <FieldHint className="mt-1">truncated</FieldHint> : null}
          </CardContent>
        </Card>
      ))}
    </div>
  );
}
