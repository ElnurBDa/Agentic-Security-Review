import type { StrategyGraph } from "@agentic-security-review/strategy-graph";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { createFileRoute, Link, useNavigate } from "@tanstack/react-router";
import { Archive, ChevronLeft, Copy, FlaskConical, Rocket, Save, ShieldCheck } from "lucide-react";
import { lazy, Suspense, useCallback, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";
import { useCan } from "@/features/session/hooks";
import { YamlPane } from "@/features/yaml/yaml-pane";
import { api, errorMessage, unwrap } from "@/shared/api/client";
import { qk } from "@/shared/api/keys";
import { fmtDate, fmtPct } from "@/shared/lib/format";
import { Badge, Button, Callout, Card, ErrorState, Segmented, Skeleton } from "@/shared/ui";

const StrategyEditor = lazy(() => import("@/features/studio/editor").then((m) => ({ default: m.StrategyEditor })));

// dirty = a STRUCTURAL change (nodes, params, edges); moving nodes is saved with the next save but never blocks a benchmark
const shape = (g: StrategyGraph) =>
  JSON.stringify({
    n: g.nodes.map(({ position: _p, ...n }) => n).sort((a, b) => a.id.localeCompare(b.id)),
    e: [...g.edges].map((e) => `${e.source}>${e.sourcePort ?? "next"}>${e.target}`).sort(),
  });

export const Route = createFileRoute("/strategies/$key")({ component: StrategyPage });

type Gate = {
  passed?: boolean;
  reasons?: string[];
  thresholds?: { minFpAgreePct: number; maxFalseAlarmPct: number; minScored: number };
  metric?: { fpAgreePct?: number | null; falseAlarmPct?: number | null; knownFp?: number; n?: number } | null;
  runId?: string;
  caveat?: string;
  at?: string;
};

function StrategyPage() {
  const { t } = useTranslation();
  const { key } = Route.useParams();
  const can = useCan();
  const qc = useQueryClient();
  const navigate = useNavigate();
  const q = useQuery({
    queryKey: qk.strategies.detail(key),
    queryFn: () => unwrap(api.api.strategies({ key: encodeURIComponent(key) }).get()),
  });
  const draft = useRef<StrategyGraph | null>(null);
  const [dirty, setDirty] = useState(false);
  const base = useRef<string | null>(null);
  const [view, setView] = useState<"graph" | "yaml">("graph");
  // Remount whichever view we switch INTO so it picks up edits made in the other one (both read draft.current).
  const [nonce, setNonce] = useState(0);
  const switchView = (v: "graph" | "yaml") => {
    setNonce((n) => n + 1);
    setView(v);
  };
  const onChange = useCallback((g: StrategyGraph) => {
    base.current ??= shape(g);
    setDirty(shape(g) !== base.current);
    draft.current = g;
  }, []);
  const onYaml = useCallback((parsed: unknown) => {
    const g = parsed as StrategyGraph;
    if (!g || !Array.isArray(g.nodes) || !Array.isArray(g.edges)) return; // keep editing; the server validates on Save
    draft.current = g;
    try {
      setDirty(shape(g) !== base.current);
    } catch {
      setDirty(true);
    }
  }, []);
  const k = encodeURIComponent(key);
  const refresh = () => {
    void qc.invalidateQueries({ queryKey: ["strategies"] });
  };
  const save = useMutation({
    mutationFn: () => unwrap(api.api.strategies({ key: k }).put({ graph: draft.current as never })),
    onSuccess: () => {
      base.current = draft.current ? shape(draft.current) : null;
      setDirty(false);
      toast.success(t("common.saved"));
      refresh();
    },
    onError: (e) => toast.error(errorMessage(e)),
  });
  const dup = useMutation({
    mutationFn: () => unwrap(api.api.strategies({ key: k }).duplicate.post({})),
    onSuccess: (d) => {
      toast.success(t("studio.created"));
      void navigate({ to: "/strategies/$key", params: { key: d.key } });
    },
    onError: (e) => toast.error(errorMessage(e)),
  });
  const bench = useMutation({
    mutationFn: () => unwrap(api.api.strategies({ key: k }).benchmark.post({})),
    onSuccess: (r) => {
      toast.success(t("studio.benchmarkStarted"));
      refresh();
      void navigate({ to: "/validation/runs/$runId", params: { runId: r.run.id } });
    },
    onError: (e) => toast.error(errorMessage(e)),
  });
  const promote = useMutation({
    mutationFn: () => unwrap(api.api.strategies({ key: k }).promote.post()),
    onSuccess: () => {
      toast.success(t("studio.promote"));
      refresh();
    },
    onError: (e) => toast.error(errorMessage(e)),
  });
  const archive = useMutation({
    mutationFn: () => unwrap(api.api.strategies({ key: k }).archive.post()),
    onSuccess: () => {
      refresh();
      void navigate({ to: "/strategies" });
    },
    onError: (e) => toast.error(errorMessage(e)),
  });

  if (q.isLoading) return <Skeleton className="h-[70vh]" />;
  if (q.isError || !q.data) return <ErrorState error={q.error} onRetry={() => q.refetch()} />;
  const d = q.data as unknown as {
    kind: "builtin" | "composed";
    key: string;
    name: string;
    summary?: string;
    description?: string | null;
    status: string;
    version?: number;
    template?: StrategyGraph;
    graph?: StrategyGraph;
    benchmark?: Gate | null;
    profile?: { basis: string };
  };
  const builtin = d.kind === "builtin";
  const graph = builtin ? d.template! : d.graph!;
  const editable = !builtin && d.status === "draft" && can.analyze;
  const gate = d.benchmark ?? null;
  if (!draft.current) draft.current = graph;
  base.current ??= shape(graph);

  return (
    <div className="space-y-4">
      <Link to="/strategies" className="inline-flex items-center gap-1 text-sm text-muted-foreground hover:text-foreground">
        <ChevronLeft className="size-4" />
        {t("studio.title")}
      </Link>
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <code className="text-sm text-muted-foreground">
              {d.key}
              {d.version ? ` · v${d.version}` : ""}
            </code>
            <Badge variant={d.status === "production" ? "success" : d.status === "benchmarking" ? "info" : "neutral"}>
              {builtin ? "built-in" : t(`enum.strategyStatus.${d.status as "draft"}`)}
            </Badge>
          </div>
          <h1 className="mt-1 text-[22px] font-semibold tracking-[-0.02em]">{d.name}</h1>
          <p className="mt-1 max-w-3xl text-sm text-muted-foreground">{d.summary ?? d.description}</p>
        </div>
        <div className="flex flex-wrap gap-2">
          {can.analyze ? (
            <Button variant="outline" loading={dup.isPending} onClick={() => dup.mutate()}>
              <Copy />
              {t("common.duplicate")}
            </Button>
          ) : null}
          {editable ? (
            <Button variant="outline" loading={save.isPending} disabled={!dirty} onClick={() => save.mutate()}>
              <Save />
              {t("studio.save")}
            </Button>
          ) : null}
          {editable ? (
            <Button variant="soft" loading={bench.isPending} disabled={dirty} onClick={() => bench.mutate()}>
              <FlaskConical />
              {t("studio.benchmark")}
            </Button>
          ) : null}
          {!builtin && d.status === "draft" && can.admin ? (
            <Button variant="primary" loading={promote.isPending} disabled={!gate?.passed || dirty} onClick={() => promote.mutate()}>
              <Rocket />
              {t("studio.promote")}
            </Button>
          ) : null}
          {!builtin && can.admin && d.status !== "archived" ? (
            <Button variant="ghost" loading={archive.isPending} onClick={() => archive.mutate()}>
              <Archive />
              {t("studio.archive")}
            </Button>
          ) : null}
        </div>
      </div>
      {builtin ? (
        <Callout tone="info">{t("studio.readOnlyBuiltin")}</Callout>
      ) : d.status === "production" ? (
        <Callout tone="info">{t("studio.readOnlyProduction")}</Callout>
      ) : null}
      {!builtin ? (
        <Card className="p-4">
          <div className="flex flex-wrap items-center gap-3">
            <ShieldCheck className="size-5 text-muted-foreground" />
            <span className="font-medium">{t("studio.gate.title")}</span>
            {!gate?.at ? (
              <Badge>{gate?.runId ? "running…" : t("studio.gate.none")}</Badge>
            ) : (
              <Badge variant={gate.passed ? "success" : "warning"}>{gate.passed ? t("studio.gate.passed") : t("studio.gate.failed")}</Badge>
            )}
            {gate?.metric ? (
              <span className="text-sm text-muted-foreground tabular">
                FP-agree {fmtPct(gate.metric.fpAgreePct)} (≥ {gate.thresholds?.minFpAgreePct}%) · false alarm{" "}
                {fmtPct(gate.metric.falseAlarmPct)} (≤ {gate.thresholds?.maxFalseAlarmPct}%) · {gate.metric.knownFp} labelled
              </span>
            ) : null}
            {gate?.runId ? (
              <Link to="/validation/runs/$runId" params={{ runId: gate.runId }} className="text-sm text-link hover:underline">
                run →
              </Link>
            ) : null}
            {gate?.at ? <span className="ml-auto text-xs text-subtle-foreground">{fmtDate(gate.at)}</span> : null}
          </div>
          {gate?.reasons?.length ? (
            <ul className="mt-2 list-disc pl-9 text-sm text-warning">
              {gate.reasons.map((r, i) => (
                <li key={i}>{r}</li>
              ))}
            </ul>
          ) : null}
          <p className="mt-2 pl-8 text-xs text-subtle-foreground">{t("studio.gate.caveat")}</p>
        </Card>
      ) : null}
      <Segmented<"graph" | "yaml">
        value={view}
        onValueChange={switchView}
        options={[
          { value: "graph", label: t("yaml.graph") },
          { value: "yaml", label: t("yaml.yaml") },
        ]}
      />
      {view === "graph" ? (
        <Suspense fallback={<Skeleton className="h-[60vh]" />}>
          <StrategyEditor
            key={`${d.key}:${d.version ?? 0}:${nonce}`}
            graph={draft.current ?? graph}
            readOnly={!editable}
            onChange={editable ? onChange : undefined}
          />
        </Suspense>
      ) : (
        <YamlPane
          key={`${d.key}:${d.version ?? 0}:yaml:${nonce}`}
          editable={editable}
          value={draft.current ?? graph}
          onValidChange={onYaml}
          height="60vh"
        />
      )}
    </div>
  );
}
