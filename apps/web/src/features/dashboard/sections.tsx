/** Dashboard sections. Every chart has a legend (≥ 2 series), a hover tooltip and a table view. */
import { useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { Activity, Boxes, CircleCheck, GitPullRequestArrow, Inbox, Info, Plug, ShieldQuestion, Sparkles, Zap } from "lucide-react";
import { type ReactNode, useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import {
  Bar,
  CartesianGrid,
  ComposedChart,
  LabelList,
  Line,
  ResponsiveContainer,
  Scatter,
  ScatterChart,
  Tooltip,
  XAxis,
  YAxis,
  ZAxis,
} from "recharts";
import { DispositionBadge, OUTCOME_META, OutcomeBadge, SEV_VAR, StrategyChip } from "@/entities";
import { cn } from "@/shared/lib/cn";
import { fmtCompact, fmtDuration, fmtNumber, fmtPct, fmtRelative } from "@/shared/lib/format";
import { useNow } from "@/shared/lib/hooks";
import {
  AXIS,
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
  ChartCard,
  ChartTooltip,
  DataTable,
  ErrorState,
  GRID,
  Legend,
  Popover,
  Segmented,
  type Series,
  Skeleton,
  Sparkline,
} from "@/shared/ui";
import {
  type Benchmarks,
  dashboardActivity,
  dashboardAgreement,
  dashboardBenchmarks,
  dashboardDisposition,
  dashboardOverview,
  dashboardRepos,
  dashboardTimeseries,
} from "./queries";

// ─── KPI tiles ─────────────────────────────────────────────────────────────────
function Kpi({
  label,
  value,
  sub,
  icon: Icon,
  spark,
  to,
  accent,
}: {
  label: string;
  value: ReactNode;
  sub?: ReactNode;
  icon: typeof Boxes;
  spark?: number[];
  to?: string;
  accent?: boolean;
}) {
  const body = (
    <Card
      className={cn(
        "group h-full p-4 transition-colors",
        to && "hover:border-border-strong",
        accent && "border-primary/30 bg-primary-soft/40",
      )}
    >
      <div className="flex items-center justify-between gap-2 text-[13px] text-muted-foreground">
        <span className="truncate">{label}</span>
        <Icon className="size-4 shrink-0 text-subtle-foreground group-hover:text-primary" />
      </div>
      <div className="tabular mt-2 text-[26px] font-semibold leading-none tracking-[-0.02em]">{value}</div>
      <div className="mt-1.5 truncate text-xs text-muted-foreground">{sub}</div>
      {spark ? <Sparkline values={spark} className="mt-2" /> : null}
    </Card>
  );
  return to ? (
    <Link to={to} className="block h-full rounded-xl focus-visible:outline-offset-4">
      {body}
    </Link>
  ) : (
    body
  );
}

export function KpiRow() {
  const { t } = useTranslation();
  const ov = useQuery(dashboardOverview);
  const ts = useQuery(dashboardTimeseries(30));
  if (ov.isError) return <ErrorState error={ov.error} onRetry={() => ov.refetch()} />;
  if (!ov.data)
    return (
      <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
        {Array.from({ length: 6 }, (_, i) => (
          <Skeleton key={i} className="h-[132px] rounded-xl" />
        ))}
      </div>
    );
  const o = ov.data;
  const v24 = Object.values(o.verdicts24h).reduce((a, b) => a + b, 0);
  return (
    <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
      <Kpi
        label={t("dashboard.kpi.hypotheses")}
        value={fmtNumber(o.findings.total)}
        sub={o.byClass
          .map((c) => `${c.n} ${c.cls.toUpperCase()}`)
          .slice(0, 3)
          .join(" · ")}
        icon={Boxes}
        spark={ts.data?.map((d) => d.ingested)}
        to="/hypotheses"
      />
      <Kpi
        label={t("dashboard.kpi.unprocessed")}
        value={fmtNumber(o.findings.byReview.unreviewed)}
        sub={t("dashboard.kpi.processed", { pct: String(o.processedPct) })}
        icon={ShieldQuestion}
        to="/hypotheses"
        accent={o.findings.byReview.unreviewed > 0}
      />
      <Kpi
        label={t("dashboard.kpi.verdicts24")}
        value={fmtNumber(v24)}
        sub={
          Object.entries(o.verdicts24h)
            .map(([k, n]) => `${n} ${t(`enum.outcome.${k as "supported_tp"}`)}`)
            .join(" · ") || "—"
        }
        icon={Sparkles}
        spark={ts.data?.map((d) => d.tp + d.fp + d.hardening + d.inconclusive + d.held)}
        to="/validation"
      />
      <Kpi
        label={t("dashboard.kpi.awaiting")}
        value={fmtNumber(o.review.awaitingApproval + o.review.humanReview)}
        sub={t("dashboard.kpi.approvals", { count: o.review.awaitingApproval })}
        icon={Inbox}
        to="/review"
      />
      <Kpi
        label={t("dashboard.kpi.activeRuns")}
        value={fmtNumber(o.runs.active)}
        sub={t("dashboard.kpi.queue", { queued: String(o.jobs.queued), running: String(o.jobs.running) })}
        icon={Activity}
        to="/validation"
      />
      <Kpi
        label={t("dashboard.kpi.tokens7d")}
        value={fmtCompact(o.jobs.tokens7d)}
        sub={t("dashboard.kpi.tokens24", { value: fmtCompact(o.jobs.tokens24h) })}
        icon={Zap}
        spark={ts.data?.map((d) => d.tokens)}
      />
    </div>
  );
}

// ─── verdict flow (stacked columns + human-decision line, one axis: counts) ─────
const FLOW: Series[] = [
  { key: "tp", label: "True positive", color: "var(--viz-tp)" },
  { key: "fp", label: "False positive", color: "var(--viz-fp)" },
  { key: "hardening", label: "Hardening", color: "var(--viz-hardening)" },
  { key: "inconclusive", label: "Inconclusive", color: "var(--viz-inconclusive)" },
  { key: "held", label: "Held for human", color: "var(--viz-pending)" },
];

export function VerdictFlow() {
  const { t } = useTranslation();
  const [days, setDays] = useState(30);
  const ts = useQuery(dashboardTimeseries(days));
  const data = ts.data ?? [];
  const series: Series[] = [...FLOW, { key: "human", label: "Human decisions", color: "var(--foreground)" }];
  return (
    <ChartCard
      title={t("dashboard.flow.title")}
      description={t("dashboard.flow.subtitle")}
      series={series}
      className="xl:col-span-2"
      actions={
        <Segmented
          size="sm"
          value={String(days)}
          onValueChange={(v) => setDays(Number(v))}
          options={[
            { value: "14", label: "14 d" },
            { value: "30", label: "30 d" },
            { value: "90", label: "90 d" },
          ]}
          ariaLabel="Range"
        />
      }
      table={
        <DataTable
          columns={[{ key: "day", label: "Day" }, ...series.map((s) => ({ key: s.key, label: s.label, align: "right" as const }))]}
          rows={data.map((d) => ({ ...d }))}
        />
      }
    >
      {ts.isLoading ? (
        <Skeleton className="h-64 w-full" />
      ) : (
        <div className="h-64">
          <ResponsiveContainer>
            <ComposedChart data={data} margin={{ top: 8, right: 8, left: -12, bottom: 0 }} barCategoryGap={days > 30 ? 1 : 3}>
              <CartesianGrid {...GRID} />
              <XAxis dataKey="day" {...AXIS} tickFormatter={(d: string) => d.slice(5)} minTickGap={24} />
              <YAxis {...AXIS} allowDecimals={false} width={44} />
              <Tooltip cursor={{ fill: "var(--surface-2)" }} content={(p) => <ChartTooltip {...(p as object)} />} />
              {FLOW.map((s, i) => (
                <Bar
                  key={s.key}
                  dataKey={s.key}
                  name={s.label}
                  stackId="v"
                  fill={s.color}
                  stroke="var(--surface)"
                  strokeWidth={1}
                  radius={i === FLOW.length - 1 ? [4, 4, 0, 0] : 0}
                  isAnimationActive={false}
                />
              ))}
              <Line
                type="monotone"
                dataKey="human"
                name="Human decisions"
                stroke="var(--foreground)"
                strokeWidth={2}
                dot={false}
                strokeDasharray="4 3"
                isAnimationActive={false}
              />
            </ComposedChart>
          </ResponsiveContainer>
        </div>
      )}
    </ChartCard>
  );
}

// ─── outcome mix (part-to-whole meter — 5 categories, labelled) ─────────────────
export function OutcomeMix() {
  const { t } = useTranslation();
  const ov = useQuery(dashboardOverview);
  const counts = ov.data?.verdicts24h ?? {};
  const keys = ["supported_tp", "refuted_fp", "hardening", "inconclusive", "pending"] as const;
  const total = keys.reduce((a, k) => a + (counts[k] ?? 0), 0);
  const viz = {
    supported_tp: "var(--viz-tp)",
    refuted_fp: "var(--viz-fp)",
    hardening: "var(--viz-hardening)",
    inconclusive: "var(--viz-inconclusive)",
    pending: "var(--viz-pending)",
  };
  return (
    <Card>
      <CardHeader className="pb-2">
        <div>
          <CardTitle>{t("dashboard.mix.title")}</CardTitle>
          <CardDescription>{t("dashboard.mix.subtitle")}</CardDescription>
        </div>
      </CardHeader>
      <CardContent>
        {!total ? (
          <p className="py-6 text-center text-sm text-muted-foreground">{t("dashboard.activity.empty")}</p>
        ) : (
          <>
            <div className="flex h-3 w-full gap-[2px] overflow-hidden rounded-full" role="img" aria-label="Outcome distribution">
              {keys
                .filter((k) => counts[k])
                .map((k) => (
                  <div
                    key={k}
                    style={{ width: `${(100 * (counts[k] ?? 0)) / total}%`, background: viz[k] }}
                    title={`${t(`enum.outcome.${k}`)}: ${counts[k]}`}
                  />
                ))}
            </div>
            <ul className="mt-4 space-y-2">
              {keys.map((k) => {
                const n = counts[k] ?? 0;
                const M = OUTCOME_META[k];
                return (
                  <li key={k} className="flex items-center gap-2 text-sm">
                    <M.icon className="size-4" style={{ color: viz[k] }} aria-hidden />
                    <span className="text-muted-foreground">{t(`enum.outcome.${k}`)}</span>
                    <span className="tabular ml-auto font-medium">{fmtNumber(n)}</span>
                    <span className="tabular w-10 text-right text-xs text-subtle-foreground">
                      {total ? Math.round((100 * n) / total) : 0}%
                    </span>
                  </li>
                );
              })}
            </ul>
          </>
        )}
      </CardContent>
    </Card>
  );
}

// ─── benchmark leaderboard + Pareto ────────────────────────────────────────────
type Snapshot = Benchmarks[number];
type Metric = {
  strategy: string;
  n: number;
  fpAgreePct: number | null;
  falseAlarmPct: number | null;
  incPct: number;
  avgTokens: number;
  avgMs: number;
  knownFp: number;
  errs: number;
};

function useSnapshots() {
  const q = useQuery(dashboardBenchmarks);
  const snaps = q.data ?? [];
  const [label, setLabel] = useState<string | null>(null);
  const current = snaps.find((s) => s.label === label) ?? snaps[0];
  return { q, snaps, current, setLabel };
}

function MetricInfo() {
  const { t } = useTranslation();
  return (
    <Popover
      trigger={
        <button type="button" aria-label="Metric definitions" className="rounded p-0.5 text-subtle-foreground hover:text-foreground">
          <Info className="size-3.5" />
        </button>
      }
    >
      <p className="text-xs leading-relaxed text-muted-foreground">{t("dashboard.leaderboard.definitions")}</p>
    </Popover>
  );
}

function SnapshotPicker({ snaps, current, onPick }: { snaps: Snapshot[]; current?: Snapshot; onPick(l: string): void }) {
  return (
    <select
      aria-label="Benchmark batch"
      value={current?.label}
      onChange={(e) => onPick(e.target.value)}
      className="h-8 max-w-[14rem] truncate rounded-md border border-input bg-surface px-2 text-xs"
    >
      {snaps.map((s) => (
        <option key={s.label} value={s.label}>
          {s.source === "archive" ? `${s.label} · ${s.model}` : `live · ${String((s.extras as { runName?: string }).runName ?? s.label)}`}
        </option>
      ))}
    </select>
  );
}

export function Leaderboard() {
  const { t } = useTranslation();
  const { q, snaps, current, setLabel } = useSnapshots();
  const [sort, setSort] = useState<"fpAgreePct" | "falseAlarmPct" | "avgTokens">("fpAgreePct");
  const rows = useMemo(() => {
    const ms = ((current?.metrics ?? []) as unknown as Metric[]).filter((m) => m.n > 0);
    return [...ms].sort((a, b) =>
      sort === "fpAgreePct"
        ? (b.fpAgreePct ?? -1) - (a.fpAgreePct ?? -1)
        : sort === "falseAlarmPct"
          ? (a.falseAlarmPct ?? 999) - (b.falseAlarmPct ?? 999)
          : a.avgTokens - b.avgTokens,
    );
  }, [current, sort]);
  const max = Math.max(1, ...rows.map((r) => r.avgTokens));
  return (
    <Card className="flex min-w-0 flex-col xl:col-span-2">
      <CardHeader className="pb-2">
        <div className="min-w-0">
          <CardTitle className="flex items-center gap-1.5">
            {t("dashboard.leaderboard.title")}
            <MetricInfo />
          </CardTitle>
          <CardDescription>{t("dashboard.leaderboard.subtitle")}</CardDescription>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <SnapshotPicker snaps={snaps} current={current} onPick={setLabel} />
          <Segmented<typeof sort>
            size="sm"
            value={sort}
            onValueChange={setSort}
            options={[
              { value: "fpAgreePct", label: t("dashboard.leaderboard.fpAgree") },
              { value: "falseAlarmPct", label: t("dashboard.leaderboard.falseAlarm") },
              { value: "avgTokens", label: t("dashboard.leaderboard.tokens") },
            ]}
            ariaLabel="Sort"
          />
        </div>
      </CardHeader>
      <CardContent className="overflow-x-auto">
        {q.isLoading ? (
          <Skeleton className="h-72 w-full" />
        ) : (
          <table className="w-full min-w-[640px] text-sm">
            <thead>
              <tr className="text-left text-xs text-muted-foreground">
                <th className="py-2 font-medium">{t("dashboard.leaderboard.strategy")}</th>
                <th className="py-2 text-right font-medium">{t("dashboard.leaderboard.fpAgree")}</th>
                <th className="py-2 text-right font-medium">{t("dashboard.leaderboard.falseAlarm")}</th>
                <th className="py-2 text-right font-medium">{t("dashboard.leaderboard.inconclusive")}</th>
                <th className="w-[28%] py-2 pl-4 font-medium">{t("dashboard.leaderboard.tokens")}</th>
                <th className="py-2 text-right font-medium">{t("dashboard.leaderboard.latency")}</th>
                <th className="py-2 text-right font-medium">{t("dashboard.leaderboard.n")}</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r, i) => (
                <tr key={r.strategy} className="border-t border-border/70">
                  <td className="py-2 pr-2">
                    <span className="mr-2 inline-block w-4 text-right text-xs text-subtle-foreground tabular">{i + 1}</span>
                    <Link to="/strategies/$key" params={{ key: r.strategy }} className="hover:underline">
                      <StrategyChip strategy={r.strategy} />
                    </Link>
                  </td>
                  <td className={cn("tabular py-2 text-right font-medium", (r.fpAgreePct ?? 0) >= 90 && "text-success")}>
                    {fmtPct(r.fpAgreePct)}
                  </td>
                  <td className={cn("tabular py-2 text-right", (r.falseAlarmPct ?? 0) >= 20 && "text-danger")}>
                    {fmtPct(r.falseAlarmPct)}
                  </td>
                  <td className="tabular py-2 text-right text-muted-foreground">{fmtPct(r.incPct)}</td>
                  <td className="py-2 pl-4">
                    <div className="flex items-center gap-2">
                      <div className="h-1.5 flex-1 rounded-full bg-surface-2">
                        <div className="h-full rounded-full bg-chart-2" style={{ width: `${(100 * r.avgTokens) / max}%` }} />
                      </div>
                      <span className="tabular w-12 text-right text-xs text-muted-foreground">{fmtCompact(r.avgTokens)}</span>
                    </div>
                  </td>
                  <td className="tabular py-2 text-right text-xs text-muted-foreground">{fmtDuration(r.avgMs)}</td>
                  <td className="tabular py-2 text-right text-xs text-subtle-foreground">{r.n}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        {current ? (
          <p className="mt-3 text-xs text-subtle-foreground">
            {current.source === "archive"
              ? `Archive · ${current.findings} findings · ${fmtNumber(current.cells)} cells · ${current.knownFp} known FPs`
              : `Live run · ${current.findings} findings · ${current.knownFp} known FPs`}{" "}
            — {t("dashboard.leaderboard.definitions").split(".").slice(-2).join(".").trim()}
          </p>
        ) : null}
      </CardContent>
    </Card>
  );
}

/** Pareto frontier: lowest cost for a given FP-agree (one series → no legend; frontier points labelled). */
export function ParetoChart() {
  const { t } = useTranslation();
  const { snaps, current, setLabel } = useSnapshots();
  const pts = ((current?.metrics ?? []) as unknown as Metric[])
    .filter((m) => m.fpAgreePct != null && m.avgTokens > 0)
    .map((m) => ({ x: m.avgTokens, y: m.fpAgreePct!, z: m.n, name: m.strategy }));
  const frontier = [...pts]
    .sort((a, b) => a.x - b.x)
    .reduce<typeof pts>((acc, p) => {
      if (!acc.length || p.y > acc[acc.length - 1]!.y) acc.push(p);
      return acc;
    }, []);
  const onFrontier = new Set(frontier.map((p) => p.name));
  return (
    <ChartCard
      title={t("dashboard.pareto.title")}
      description={t("dashboard.pareto.subtitle")}
      actions={<SnapshotPicker snaps={snaps} current={current} onPick={setLabel} />}
      series={[
        { key: "f", label: "On the frontier", color: "var(--chart-1)" },
        { key: "o", label: "Dominated", color: "var(--chart-7)" },
      ]}
      table={
        <DataTable
          columns={[
            { key: "name", label: "Strategy" },
            { key: "x", label: t("dashboard.pareto.x"), align: "right" },
            { key: "y", label: t("dashboard.pareto.y"), align: "right" },
          ]}
          rows={pts.map((p) => ({ name: p.name, x: fmtNumber(p.x), y: `${p.y}%` }))}
        />
      }
    >
      <div className="h-72">
        <ResponsiveContainer>
          <ScatterChart margin={{ top: 20, right: 64, left: -8, bottom: 8 }}>
            <CartesianGrid stroke="var(--chart-grid)" strokeDasharray="3 3" />
            <XAxis
              type="number"
              dataKey="x"
              name={t("dashboard.pareto.x")}
              scale="log"
              domain={["auto", "auto"]}
              {...AXIS}
              tickFormatter={(v: number) => fmtCompact(v)}
            />
            <YAxis
              type="number"
              dataKey="y"
              name={t("dashboard.pareto.y")}
              domain={[(min: number) => Math.max(0, Math.floor(min / 10) * 10), 100]}
              {...AXIS}
              unit="%"
              width={48}
            />
            <ZAxis type="number" dataKey="z" range={[60, 160]} />
            <Tooltip
              cursor={{ strokeDasharray: "3 3", stroke: "var(--border-strong)" }}
              content={({ active, payload }) =>
                active && payload?.[0] ? (
                  <div className="rounded-lg border border-border bg-surface px-3 py-2 text-xs shadow-[var(--shadow-pop)]">
                    <div className="font-mono font-medium">{(payload[0].payload as { name: string }).name}</div>
                    <div className="mt-1 text-muted-foreground">
                      {fmtNumber((payload[0].payload as { x: number }).x)} tokens · {(payload[0].payload as { y: number }).y}% FP-agree
                    </div>
                  </div>
                ) : null
              }
            />
            <Scatter
              data={frontier}
              line={{ stroke: "var(--chart-1)", strokeWidth: 2 }}
              lineType="joint"
              fill="var(--chart-1)"
              stroke="var(--surface)"
              strokeWidth={2}
              isAnimationActive={false}
            >
              <LabelList
                dataKey="name"
                position="top"
                offset={9}
                formatter={(v: unknown) =>
                  String(v).replace(
                    /-(single|av-only|tiered|panel|converge|self-consistency|multimodel|blind-neutral|evidence-forced|debate-judge|debate-av)$/,
                    "",
                  )
                }
                style={{ fill: "var(--foreground)", fontSize: 11, fontFamily: "var(--font-mono)" }}
              />
            </Scatter>
            <Scatter
              data={pts.filter((p) => !onFrontier.has(p.name))}
              fill="var(--chart-7)"
              stroke="var(--surface)"
              strokeWidth={2}
              isAnimationActive={false}
            />
          </ScatterChart>
        </ResponsiveContainer>
      </div>
    </ChartCard>
  );
}

/** Strategy × strategy agreement (sequential, single hue). */
export function AgreementHeatmap() {
  const { t } = useTranslation();
  const { snaps, current, setLabel } = useSnapshots();
  const ag = (current?.agreement ?? {}) as Record<string, Record<string, number | null>>;
  const keys = Object.keys(ag).filter((k) => k !== "b2-ah-only");
  const short = (k: string) =>
    k.replace(
      /-(single|av-only|ah-only|debate-av|debate-judge|blind-neutral|converge|evidence-forced|tiered|panel|multimodel|self-consistency)$/,
      "",
    );
  return (
    <ChartCard
      className="xl:col-span-2"
      title={t("dashboard.agreement.title")}
      description={t("dashboard.agreement.subtitle")}
      actions={<SnapshotPicker snaps={snaps} current={current} onPick={setLabel} />}
      table={
        <DataTable
          columns={[{ key: "k", label: "" }, ...keys.map((k) => ({ key: k, label: short(k), align: "right" as const }))]}
          rows={keys.map((a) => ({ k: a, ...Object.fromEntries(keys.map((b) => [b, ag[a]?.[b] ?? "—"])) }))}
        />
      }
    >
      <div className="overflow-x-auto px-2">
        <div
          className="grid min-w-[520px] gap-[2px]"
          style={{ gridTemplateColumns: `5.5rem repeat(${keys.length}, minmax(0, 1fr))` }}
          role="table"
          aria-label="Agreement matrix"
        >
          <div />
          {keys.map((k) => (
            <div key={k} className="truncate pb-1 text-center font-mono text-[10px] text-muted-foreground" title={k}>
              {short(k)}
            </div>
          ))}
          {keys.map((a) => (
            <div key={a} className="contents" role="row">
              <div className="truncate pr-1 text-right font-mono text-[10px] leading-7 text-muted-foreground" title={a}>
                {short(a)}
              </div>
              {keys.map((b) => {
                const v = ag[a]?.[b];
                const pct = v == null ? 0 : Math.round(v * 100);
                return (
                  <div
                    key={b}
                    role="cell"
                    title={`${a} ↔ ${b}: ${v ?? "—"}`}
                    className="grid h-7 place-items-center rounded-[3px] text-[10px] tabular"
                    style={{
                      background:
                        v == null
                          ? "var(--surface-2)"
                          : `color-mix(in oklab, var(--chart-2) ${Math.max(6, (pct - 20) * 1.25)}%, var(--surface))`,
                      color: pct >= 70 ? "white" : "var(--muted-foreground)",
                    }}
                  >
                    {v == null ? "" : a === b ? "" : v.toFixed(2).replace(/^0/, "")}
                  </div>
                );
              })}
            </div>
          ))}
        </div>
        <div className="mt-3 flex items-center gap-2 text-[11px] text-muted-foreground">
          <span>0.2</span>
          <div
            className="h-2 w-32 rounded-full"
            style={{ background: "linear-gradient(90deg, color-mix(in oklab, var(--chart-2) 6%, var(--surface)), var(--chart-2))" }}
          />
          <span>1.0</span>
        </div>
      </div>
    </ChartCard>
  );
}

// ─── disposition funnel ────────────────────────────────────────────────────────
export function DispositionPanel() {
  const { t } = useTranslation();
  const q = useQuery(dashboardDisposition);
  const states = Object.entries(q.data?.byState ?? {}).sort((a, b) => b[1] - a[1]);
  const max = Math.max(1, ...states.map(([, n]) => n));
  return (
    <Card className="flex flex-col">
      <CardHeader className="pb-2">
        <div>
          <CardTitle>{t("dashboard.disposition.title")}</CardTitle>
          <CardDescription>{t("dashboard.disposition.subtitle")}</CardDescription>
        </div>
        <Link to="/review" className="text-xs text-link hover:underline">
          {t("nav.review")} →
        </Link>
      </CardHeader>
      <CardContent className="space-y-4">
        {q.isLoading ? (
          <Skeleton className="h-40" />
        ) : !states.length ? (
          <p className="py-6 text-center text-sm text-muted-foreground">{t("dashboard.activity.empty")}</p>
        ) : (
          <ul className="space-y-2.5">
            {states.map(([s, n]) => (
              <li key={s} className="grid grid-cols-[8.5rem_1fr_3rem] items-center gap-3 text-sm">
                <DispositionBadge state={s} />
                <div className="h-2 rounded-full bg-surface-2">
                  <div className="h-full rounded-full bg-chart-1" style={{ width: `${(100 * n) / max}%` }} />
                </div>
                <span className="tabular text-right font-medium">{fmtNumber(n)}</span>
              </li>
            ))}
          </ul>
        )}
        {q.data?.rails.length ? (
          <div>
            <div className="mb-1.5 text-xs font-medium text-muted-foreground">{t("dashboard.disposition.rails")}</div>
            <div className="flex flex-wrap gap-1.5">
              {q.data.rails.map((r) => (
                <span
                  key={r.rail}
                  className="inline-flex items-center gap-1 rounded-md border border-border bg-surface-2 px-1.5 py-0.5 font-mono text-[11px] text-muted-foreground"
                >
                  {r.rail}
                  <span className="tabular font-sans font-semibold text-foreground">{r.n}</span>
                </span>
              ))}
            </div>
          </div>
        ) : null}
      </CardContent>
    </Card>
  );
}

// ─── repositories ──────────────────────────────────────────────────────────────
const SEV_SERIES: Series[] = (["critical", "high", "medium", "low"] as const).map((s) => ({
  key: s,
  label: s[0]!.toUpperCase() + s.slice(1),
  color: SEV_VAR[s],
}));
export function RepositoryMatrix() {
  const { t } = useTranslation();
  const q = useQuery(dashboardRepos);
  const rows = (q.data ?? []) as Record<string, number | string | boolean>[];
  const max = Math.max(1, ...rows.map((r) => Number(r.total)));
  return (
    <Card className="min-w-0 xl:col-span-2">
      <CardHeader className="pb-2">
        <div>
          <CardTitle>{t("dashboard.repos.title")}</CardTitle>
          <CardDescription>{t("dashboard.repos.subtitle")}</CardDescription>
        </div>
        <Legend series={SEV_SERIES} />
      </CardHeader>
      <CardContent className="overflow-x-auto">
        {q.isLoading ? (
          <Skeleton className="h-48" />
        ) : (
          <table className="w-full min-w-[620px] text-sm">
            <thead>
              <tr className="text-left text-xs text-muted-foreground">
                <th className="py-2 font-medium">{t("dashboard.repos.repo")}</th>
                <th className="w-[38%] py-2 font-medium">{t("dashboard.repos.severity")}</th>
                <th className="py-2 text-right font-medium">{t("dashboard.repos.open")}</th>
                <th className="py-2 text-right font-medium">{t("dashboard.repos.tpOpen")}</th>
                <th className="py-2 text-right font-medium">{t("dashboard.repos.processed")}</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => {
                const total = Number(r.total);
                const processed = total ? Math.round((100 * (total - Number(r.unprocessed))) / total) : 0;
                return (
                  <tr key={String(r.id)} className="border-t border-border/70">
                    <td className="py-2 pr-3">
                      <Link to="/hypotheses" search={{ repos: String(r.id) }} className="font-mono text-[13px] hover:underline">
                        {String(r.path)}
                      </Link>
                    </td>
                    <td className="py-2 pr-3">
                      <div
                        className="flex h-2.5 gap-[2px] overflow-hidden rounded-full"
                        style={{ width: `${Math.max(8, (100 * total) / max)}%` }}
                        title={`${r.critical} critical · ${r.high} high · ${r.medium} medium · ${r.low} low`}
                      >
                        {SEV_SERIES.map((s) =>
                          Number(r[s.key]) ? <div key={s.key} style={{ flexGrow: Number(r[s.key]), background: s.color }} /> : null,
                        )}
                      </div>
                      <div className="mt-1 text-[11px] text-subtle-foreground tabular">{fmtNumber(total)} hypotheses</div>
                    </td>
                    <td className="tabular py-2 text-right">{fmtNumber(Number(r.open))}</td>
                    <td className={cn("tabular py-2 text-right font-medium", Number(r.tp_open) > 0 && "text-outcome-tp")}>
                      {fmtNumber(Number(r.tp_open))}
                    </td>
                    <td className="py-2 text-right">
                      <span className="tabular text-xs text-muted-foreground">{processed}%</span>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </CardContent>
    </Card>
  );
}

// ─── live activity ─────────────────────────────────────────────────────────────
const KIND_ICON = { verdict: Sparkles, decision: CircleCheck, disposition: GitPullRequestArrow, sync: Plug, run: Activity } as const;
export function ActivityFeed() {
  const { t } = useTranslation();
  const now = useNow(15_000);
  const q = useQuery(dashboardActivity);
  return (
    <Card className="flex min-h-0 flex-col">
      <CardHeader className="pb-2">
        <CardTitle>{t("dashboard.activity.title")}</CardTitle>
      </CardHeader>
      <CardContent className="min-h-0 flex-1">
        {q.isLoading ? (
          <Skeleton className="h-64" />
        ) : !q.data?.length ? (
          <p className="py-6 text-center text-sm text-muted-foreground">{t("dashboard.activity.empty")}</p>
        ) : (
          <ol className="max-h-[26rem] space-y-0.5 overflow-y-auto pr-1">
            {q.data.map((a) => {
              const Icon = KIND_ICON[a.kind as keyof typeof KIND_ICON] ?? Activity;
              const to =
                a.kind === "run"
                  ? `/validation/runs/${a.ref}`
                  : a.kind === "sync"
                    ? `/connectors/${a.ref}`
                    : a.ref
                      ? `/hypotheses/${a.ref}`
                      : undefined;
              return (
                <li key={`${a.kind}-${a.id}`}>
                  <a href={to} className="flex items-start gap-2.5 rounded-lg px-2 py-1.5 hover:bg-surface-2">
                    <Icon className="mt-0.5 size-4 shrink-0 text-subtle-foreground" aria-hidden />
                    <div className="min-w-0 flex-1">
                      <div className="truncate text-[13px]">{a.title}</div>
                      <div className="mt-0.5 flex flex-wrap items-center gap-1.5 text-[11px] text-muted-foreground">
                        {a.kind === "verdict" ? (
                          <OutcomeBadge outcome={a.status} />
                        ) : a.kind === "disposition" ? (
                          <DispositionBadge state={a.status ?? ""} />
                        ) : (
                          <span className="capitalize">
                            {a.kind} · {a.status}
                          </span>
                        )}
                        {a.detail && a.kind === "verdict" ? <StrategyChip strategy={a.detail} /> : null}
                      </div>
                    </div>
                    <time className="shrink-0 text-[11px] text-subtle-foreground tabular">{fmtRelative(a.at, now)}</time>
                  </a>
                </li>
              );
            })}
          </ol>
        )}
      </CardContent>
    </Card>
  );
}

export function AgentHumanCard() {
  const { t } = useTranslation();
  const q = useQuery(dashboardAgreement);
  if (!q.data?.total) return null;
  return (
    <Card>
      <CardHeader className="pb-2">
        <div>
          <CardTitle>{t("dashboard.agentHuman.title")}</CardTitle>
          <CardDescription>{t("dashboard.agentHuman.subtitle")}</CardDescription>
        </div>
      </CardHeader>
      <CardContent>
        <div className="tabular text-2xl font-semibold">{q.data.agreementPct}%</div>
        <p className="text-xs text-muted-foreground">
          {t("dashboard.agentHuman.agreement", { pct: String(q.data.agreementPct ?? "—"), n: String(q.data.total) })}
        </p>
        <ul className="mt-3 space-y-1 text-xs">
          {q.data.cells
            .sort((a, b) => b.n - a.n)
            .slice(0, 6)
            .map((c, i) => (
              <li key={i} className="flex items-center gap-2">
                <OutcomeBadge outcome={c.ai} short by="ai" />
                <span className="text-subtle-foreground">vs</span>
                <OutcomeBadge outcome={c.human} short by="human" />
                <span className="text-subtle-foreground">({c.origin})</span>
                <span className="tabular ml-auto font-medium">{c.n}</span>
              </li>
            ))}
        </ul>
      </CardContent>
    </Card>
  );
}
