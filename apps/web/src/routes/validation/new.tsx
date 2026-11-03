import type { RunMode } from "@agentic-security-review/domain";
import { useMutation, useQuery } from "@tanstack/react-query";
import { createFileRoute, Link, useNavigate } from "@tanstack/react-router";
import { Check, ChevronLeft, ChevronRight, FlaskConical, Rocket, Route as RouteIcon, Sparkles, X } from "lucide-react";
import { useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";
import { SeverityBadge, StrategyChip } from "@/entities";
import type { HbSearch } from "@/features/hypotheses/search";
import { useMeta } from "@/features/session/hooks";
import { peekScope, type ScopeHandoff, takeScope } from "@/features/validation/handoff";
import { type Plan, playbooksQuery, repositoriesQuery, strategiesQuery } from "@/features/validation/queries";
import { api, errorMessage, unwrap } from "@/shared/api/client";
import { cn } from "@/shared/lib/cn";
import { fmtCompact, fmtDuration, fmtNumber } from "@/shared/lib/format";
import { useDebounced } from "@/shared/lib/hooks";
import {
  Badge,
  Button,
  Callout,
  Card,
  CardContent,
  Checkbox,
  ErrorState,
  FieldHint,
  Input,
  Label,
  PageHeader,
  Segmented,
  Select,
  Skeleton,
} from "@/shared/ui";

export const Route = createFileRoute("/validation/new")({ component: Wizard });

const STEPS = ["scope", "route", "options", "review"] as const;
type Step = (typeof STEPS)[number];
const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;
const CLASSES = ["sast", "sca", "secret", "iac", "container"] as const;

interface State {
  scope: ScopeHandoff | null;
  filter: { repos: string[]; severities: string[]; classes: string[]; review: "unreviewed" | "ai_assessed" | "open" | "all" };
  includeDecided: boolean;
  routeKind: "playbook" | "strategy";
  playbookKey?: string;
  strategy: string;
  model?: string;
  mode: Exclude<RunMode, "benchmark">;
  name: string;
  budget: string;
  rounds?: number;
  panelK?: number;
  samples?: number;
}

const filterFromHb = (f: HbSearch): State["filter"] => ({
  repos: f.repos?.split(",") ?? [],
  severities: f.severities?.split(",") ?? [],
  classes: f.classes?.split(",") ?? [],
  review: (["unreviewed", "ai_assessed", "open", "all"] as const).find((r) => r === f.review) ?? "unreviewed",
});

function body(s: State) {
  const scope =
    s.scope?.kind === "ids"
      ? { findingIds: s.scope.ids, includeDecided: s.includeDecided }
      : {
          filter: {
            ...(s.filter.repos.length ? { repos: s.filter.repos.join(",") } : {}),
            ...(s.filter.severities.length ? { severities: s.filter.severities.join(",") } : {}),
            ...(s.filter.classes.length ? { classes: s.filter.classes.join(",") } : {}),
            ...(s.filter.review !== "all" ? { review: s.filter.review } : {}),
          },
          includeDecided: s.includeDecided,
        };
  return {
    mode: s.mode,
    name: s.name || undefined,
    scope,
    route: s.routeKind === "playbook" ? { playbookKey: s.playbookKey, model: s.model } : { strategy: s.strategy, model: s.model },
    budget: s.budget ? { maxTokens: Number(s.budget) } : undefined,
    runConfig: s.rounds || s.panelK || s.samples ? { rounds: s.rounds, panelK: s.panelK, samples: s.samples } : undefined,
  };
}

function ChipToggle({ on, onClick, children }: { on: boolean; onClick(): void; children: React.ReactNode }) {
  return (
    <button
      type="button"
      aria-pressed={on}
      onClick={onClick}
      className={cn(
        "inline-flex h-8 items-center gap-1.5 rounded-lg border px-2.5 text-[13px] transition-colors",
        on
          ? "border-primary bg-primary-soft text-primary-soft-foreground"
          : "border-border bg-surface text-muted-foreground hover:border-border-strong hover:text-foreground",
      )}
    >
      {on ? <Check className="size-3.5" /> : null}
      {children}
    </button>
  );
}

function Wizard() {
  const { t } = useTranslation();
  const navigate = useNavigate();
  const meta = useMeta();
  const [step, setStep] = useState<Step>("scope");
  const [s, setS] = useState<State>(() => {
    const h = peekScope() ? takeScope() : null;
    return {
      scope: h?.kind === "ids" ? h : null,
      filter: h?.kind === "filter" ? filterFromHb(h.filter) : { repos: [], severities: [], classes: [], review: "unreviewed" },
      includeDecided: false,
      routeKind: "playbook",
      strategy: "c1-tiered",
      mode: "production",
      name: "",
      budget: "",
    };
  });
  const set = (p: Partial<State>) => setS((x) => ({ ...x, ...p }));
  const toggleIn = (k: "repos" | "severities" | "classes", v: string) =>
    setS((x) => ({
      ...x,
      filter: { ...x.filter, [k]: x.filter[k].includes(v) ? x.filter[k].filter((y) => y !== v) : [...x.filter[k], v] },
    }));
  const repos = useQuery(repositoriesQuery);
  const pbs = useQuery(playbooksQuery);
  const strats = useQuery(strategiesQuery);
  const [repoQ, setRepoQ] = useState("");
  const filteredRepos = useMemo(
    () => (repos.data ?? []).filter((r) => !repoQ || r.path.toLowerCase().includes(repoQ.toLowerCase())),
    [repos.data, repoQ],
  );
  const req = useDebounced(
    useMemo(() => body(s), [s]),
    350,
  );
  const plan = useQuery({
    queryKey: ["runs", "plan", req],
    queryFn: () => unwrap(api.api.runs.plan.post(req as never)) as Promise<Plan>,
    placeholderData: (p) => p,
    retry: false,
  });
  const launch = useMutation({
    mutationFn: () => unwrap(api.api.runs.post(body(s) as never)),
    onSuccess: (r) => {
      toast.success(t("wizard.review.launch"));
      void navigate({ to: "/validation/runs/$runId", params: { runId: r.run.id } });
    },
    onError: (e) => toast.error(errorMessage(e)),
  });
  const defaultPb = pbs.data?.find((p) => p.isDefault);
  const pbKey = s.playbookKey ?? defaultPb?.key;
  const strategyOptions = [
    ...(strats.data?.builtins ?? []).map((b) => ({ value: b.key, label: b.key, hint: b.name })),
    ...(strats.data?.composed ?? [])
      .filter((c) => c.status === "production" || s.mode !== "production")
      .map((c) => ({ value: c.key, label: c.key, hint: `${c.name} · ${c.status}` })),
  ];
  const idx = STEPS.indexOf(step);
  const p = plan.data;

  return (
    <div className="mx-auto max-w-5xl space-y-6">
      <PageHeader title={t("wizard.title")} />
      <ol className="flex flex-wrap items-center gap-2" aria-label="Steps">
        {STEPS.map((k, i) => (
          <li key={k} className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => setStep(k)}
              aria-current={k === step ? "step" : undefined}
              className={cn(
                "inline-flex h-8 items-center gap-2 rounded-full border px-3 text-[13px] font-medium",
                k === step
                  ? "border-primary bg-primary text-primary-foreground"
                  : i < idx
                    ? "border-primary/30 bg-primary-soft text-primary-soft-foreground"
                    : "border-border text-muted-foreground",
              )}
            >
              <span className="tabular">{i + 1}</span>
              {t(`wizard.steps.${k}`)}
            </button>
            {i < STEPS.length - 1 ? <ChevronRight className="size-4 text-subtle-foreground" /> : null}
          </li>
        ))}
        <li className="ml-auto text-sm text-muted-foreground tabular">{p ? t("wizard.scope.matching", { count: p.findings }) : null}</li>
      </ol>

      <Card>
        <CardContent className="space-y-5 pt-5">
          {step === "scope" ? (
            s.scope?.kind === "ids" ? (
              <div className="space-y-3">
                <Callout tone="primary" title={s.scope.label} icon={Sparkles} />
                <Button variant="ghost" size="sm" onClick={() => set({ scope: null })}>
                  {t("wizard.scope.fromFilter")}
                </Button>
              </div>
            ) : (
              <div className="space-y-5">
                <div className="space-y-2">
                  <Label>{t("wizard.scope.repos")}</Label>
                  {repos.isLoading ? (
                    <Skeleton className="h-8 w-80" />
                  ) : (
                    <>
                      {s.filter.repos.length ? (
                        <div className="flex flex-wrap items-center gap-1.5">
                          {s.filter.repos.map((id) => (
                            <button
                              key={id}
                              type="button"
                              onClick={() => toggleIn("repos", id)}
                              className="inline-flex h-7 items-center gap-1 rounded-lg border border-primary bg-primary-soft px-2 font-mono text-xs text-primary-soft-foreground"
                            >
                              {(repos.data ?? []).find((x) => x.id === id)?.path ?? id}
                              <X className="size-3" />
                            </button>
                          ))}
                          <Button size="sm" variant="ghost" onClick={() => set({ filter: { ...s.filter, repos: [] } })}>
                            {t("wizard.scope.clear")}
                          </Button>
                        </div>
                      ) : null}
                      <Input value={repoQ} onChange={(e) => setRepoQ(e.target.value)} placeholder={t("wizard.scope.searchRepos")} />
                      <div className="max-h-56 overflow-auto rounded-lg border border-border p-2">
                        <div className="flex flex-wrap gap-1.5">
                          {filteredRepos.map((r) => (
                            <ChipToggle key={r.id} on={s.filter.repos.includes(r.id)} onClick={() => toggleIn("repos", r.id)}>
                              <span className="font-mono text-xs">{r.path}</span>
                              <span className="text-[11px] text-subtle-foreground tabular">{r.findings}</span>
                            </ChipToggle>
                          ))}
                          {filteredRepos.length === 0 ? <span className="text-xs text-muted-foreground">{t("wizard.scope.noRepos")}</span> : null}
                        </div>
                      </div>
                      <FieldHint>{s.filter.repos.length ? t("wizard.scope.selectedCount", { count: s.filter.repos.length }) : t("wizard.scope.allRepos")}</FieldHint>
                    </>
                  )}
                </div>
                <div className="space-y-2">
                  <Label>{t("wizard.scope.severities")}</Label>
                  <div className="flex flex-wrap gap-2">
                    {SEVERITIES.map((v) => (
                      <ChipToggle key={v} on={s.filter.severities.includes(v)} onClick={() => toggleIn("severities", v)}>
                        <SeverityBadge severity={v} />
                      </ChipToggle>
                    ))}
                  </div>
                </div>
                <div className="space-y-2">
                  <Label>{t("wizard.scope.classes")}</Label>
                  <div className="flex flex-wrap gap-2">
                    {CLASSES.map((v) => (
                      <ChipToggle key={v} on={s.filter.classes.includes(v)} onClick={() => toggleIn("classes", v)}>
                        {t(`enum.findingClass.${v}`)}
                      </ChipToggle>
                    ))}
                  </div>
                </div>
                <div className="space-y-2">
                  <Label>{t("wizard.scope.status")}</Label>
                  <Segmented<State["filter"]["review"]>
                    value={s.filter.review}
                    onValueChange={(review) => setS((x) => ({ ...x, filter: { ...x.filter, review } }))}
                    options={(["unreviewed", "ai_assessed", "open", "all"] as const).map((r) => ({ value: r, label: t(`hb.review.${r}`) }))}
                  />
                </div>
              </div>
            )
          ) : null}

          {step === "route" ? (
            <div className="space-y-5">
              <Segmented<State["routeKind"]>
                value={s.routeKind}
                onValueChange={(routeKind) => set({ routeKind })}
                options={[
                  {
                    value: "playbook",
                    label: (
                      <>
                        <RouteIcon className="size-3.5" />
                        {t("wizard.route.playbook")}
                      </>
                    ),
                  },
                  { value: "strategy", label: t("wizard.route.single") },
                ]}
              />
              {s.routeKind === "playbook" ? (
                <div className="space-y-2">
                  <FieldHint>{t("wizard.route.playbookHelp")}</FieldHint>
                  <div className="grid gap-3 md:grid-cols-2">
                    {(pbs.data ?? []).map((pb) => {
                      const rules = pb.rules as { id: string; label?: string; strategy: string }[];
                      const fb = pb.fallback as { strategy: string; model?: string };
                      const on = pbKey === pb.key;
                      return (
                        <button
                          key={pb.key}
                          type="button"
                          onClick={() => set({ playbookKey: pb.key })}
                          aria-pressed={on}
                          className={cn(
                            "rounded-xl border p-4 text-left transition-colors",
                            on ? "border-primary bg-primary-soft/40 ring-1 ring-primary/40" : "border-border hover:border-border-strong",
                          )}
                        >
                          <div className="flex items-center gap-2">
                            <span className="font-medium">{pb.name}</span>
                            {pb.isDefault ? <Badge variant="primary">{t("wizard.route.recommended")}</Badge> : null}
                          </div>
                          <p className="mt-1 text-xs text-muted-foreground">{pb.description}</p>
                          <ul className="mt-3 space-y-1 text-xs">
                            {rules.map((r) => (
                              <li key={r.id} className="flex items-center gap-2">
                                <span className="truncate text-muted-foreground">{r.label ?? r.id}</span>
                                <span className="ml-auto">
                                  <StrategyChip strategy={r.strategy} />
                                </span>
                              </li>
                            ))}
                            <li className="flex items-center gap-2">
                              <span className="text-muted-foreground">{t("playbooks.fallback")}</span>
                              <span className="ml-auto">
                                <StrategyChip strategy={fb.strategy} />
                              </span>
                            </li>
                          </ul>
                        </button>
                      );
                    })}
                  </div>
                </div>
              ) : (
                <div className="max-w-md space-y-1.5">
                  <Label>{t("wizard.route.strategy")}</Label>
                  <Select value={s.strategy} onValueChange={(strategy) => set({ strategy })} options={strategyOptions} />
                </div>
              )}
              <div className="max-w-md space-y-1.5">
                <Label>{t("wizard.route.model")}</Label>
                <Select
                  value={s.model ?? "__playbook"}
                  onValueChange={(v) => set({ model: v === "__playbook" ? undefined : v })}
                  options={[
                    {
                      value: "__playbook",
                      label: s.routeKind === "playbook" ? "As the playbook says" : `Default (${meta.data?.defaultModel ?? "gpt-oss-120b"})`,
                    },
                    ...(meta.data?.models ?? []).map((m) => ({
                      value: m.id,
                      label: m.label,
                      hint: m.available ? m.note : t("wizard.route.modelUnavailable", { reason: m.reason ?? "" }),
                    })),
                  ]}
                />
              </div>
            </div>
          ) : null}

          {step === "options" ? (
            <div className="grid gap-5 md:grid-cols-2">
              <div className="space-y-1.5 md:col-span-2">
                <Label>{t("wizard.options.mode")}</Label>
                <Segmented<State["mode"]>
                  value={s.mode}
                  onValueChange={(mode) => set({ mode })}
                  options={[
                    { value: "production", label: t("enum.runMode.production") },
                    { value: "experiment", label: t("enum.runMode.experiment") },
                  ]}
                />
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="rname">{t("wizard.options.name")}</Label>
                <Input id="rname" value={s.name} onChange={(e) => set({ name: e.target.value })} placeholder="Nightly · payments-api" />
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="budget">
                  {t("wizard.options.budget")} <span className="font-normal text-subtle-foreground">({t("common.optional")})</span>
                </Label>
                <Input
                  id="budget"
                  inputMode="numeric"
                  value={s.budget}
                  onChange={(e) => set({ budget: e.target.value.replace(/\D/g, "") })}
                  placeholder="2000000"
                />
                <FieldHint>{t("wizard.options.budgetHelp")}</FieldHint>
              </div>
              <details className="md:col-span-2">
                <summary className="cursor-pointer text-sm font-medium">{t("wizard.options.advanced")}</summary>
                <div className="mt-3 grid gap-4 sm:grid-cols-3">
                  {(
                    [
                      ["rounds", t("wizard.options.rounds"), 1, 6],
                      ["panelK", t("wizard.options.panelK"), 1, 9],
                      ["samples", t("wizard.options.samples"), 1, 15],
                    ] as const
                  ).map(([k, label, min, max]) => (
                    <div key={k} className="space-y-1.5">
                      <Label htmlFor={k}>{label}</Label>
                      <Input
                        id={k}
                        type="number"
                        min={min}
                        max={max}
                        value={s[k] ?? ""}
                        placeholder="inherit"
                        onChange={(e) => set({ [k]: e.target.value ? Number(e.target.value) : undefined })}
                      />
                    </div>
                  ))}
                </div>
              </details>
              {s.scope?.kind !== "ids" ? (
                <label className="flex items-center gap-2 text-sm md:col-span-2">
                  <Checkbox checked={s.includeDecided} onCheckedChange={(v) => set({ includeDecided: v })} />
                  {t("wizard.scope.includeDecided")}
                </label>
              ) : null}
            </div>
          ) : null}

          {step === "review" ? (
            plan.isError ? (
              <ErrorState error={plan.error} />
            ) : !p ? (
              <Skeleton className="h-48" />
            ) : (
              <div className="space-y-5">
                {p.model.substituted ? (
                  <Callout tone="info" icon={FlaskConical}>
                    {t("runs.substitution", { requested: p.model.requested, executed: p.model.executed, reason: p.model.reason ?? "" })}
                  </Callout>
                ) : null}
                <div className="grid grid-cols-2 gap-4 sm:grid-cols-4">
                  {(
                    [
                      ["findings", fmtNumber(p.findings)],
                      ["calls", fmtNumber(p.estimate.calls)],
                      ["tokens", fmtCompact(p.estimate.tokens)],
                      ["time", fmtDuration(p.estimate.wallMs)],
                    ] as const
                  ).map(([k, v]) => (
                    <div key={k} className="rounded-xl border border-border p-3">
                      <div className="text-xs text-muted-foreground">{t(`wizard.review.${k}`)}</div>
                      <div className="tabular mt-1 text-xl font-semibold">{v}</div>
                    </div>
                  ))}
                </div>
                <div>
                  <div className="mb-2 text-sm font-medium">{t("wizard.review.perStrategy")}</div>
                  <table className="w-full text-sm">
                    <tbody>
                      {p.byStrategy.map((b) => (
                        <tr key={b.strategy} className="border-t border-border/70">
                          <td className="py-2">
                            <StrategyChip strategy={b.strategy} />
                          </td>
                          <td className="py-2 text-xs text-muted-foreground">{b.ruleLabels.join(" · ")}</td>
                          <td className="py-2 text-right tabular">{b.count}</td>
                          <td className="py-2 text-right text-xs text-muted-foreground tabular">{fmtCompact(b.tokens)} tok</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                  <FieldHint className="mt-2">
                    {t("wizard.review.estimate")} · {p.estimate.workers} workers
                  </FieldHint>
                </div>
                {p.skipped.decided || p.skipped.activeJob || p.skipped.outOfScope ? (
                  <Callout tone="warning" title={t("wizard.review.skipped")}>
                    {[
                      p.skipped.decided ? t("wizard.review.skippedDecided", { count: p.skipped.decided }) : null,
                      p.skipped.activeJob ? t("wizard.review.skippedActive", { count: p.skipped.activeJob }) : null,
                      p.skipped.outOfScope ? t("wizard.review.skippedScope", { count: p.skipped.outOfScope }) : null,
                    ]
                      .filter(Boolean)
                      .join(" · ")}
                  </Callout>
                ) : null}
                {!p.findings ? <Callout tone="warning">{t("wizard.review.nothing")}</Callout> : null}
              </div>
            )
          ) : null}
        </CardContent>
      </Card>

      <div className="flex items-center justify-between">
        {idx > 0 ? (
          <Button variant="ghost" onClick={() => setStep(STEPS[idx - 1]!)}>
            <ChevronLeft />
            {t("common.back")}
          </Button>
        ) : (
          <Button asChild variant="ghost">
            <Link to="/validation">{t("common.cancel")}</Link>
          </Button>
        )}
        {step !== "review" ? (
          <Button variant="primary" onClick={() => setStep(STEPS[idx + 1]!)}>
            {t("common.next")}
            <ChevronRight />
          </Button>
        ) : (
          <Button variant="primary" size="lg" loading={launch.isPending} disabled={!p?.findings} onClick={() => launch.mutate()}>
            <Rocket />
            {t("wizard.review.launch")}
          </Button>
        )}
      </div>
    </div>
  );
}
