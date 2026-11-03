import { SEVERITIES } from "@agentic-security-review/domain";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { createFileRoute } from "@tanstack/react-router";
import { ArrowDown, ArrowUp, Copy, FilePlus2, Plus, Save, Star, Trash2 } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";
import { SeverityBadge, StrategyChip } from "@/entities";
import { useCan, useMeta } from "@/features/session/hooks";
import { playbooksQuery, strategiesQuery } from "@/features/validation/queries";
import { YamlPane } from "@/features/yaml/yaml-pane";
import { api, errorMessage, unwrap } from "@/shared/api/client";
import { cn } from "@/shared/lib/cn";
import { Badge, Button, Card, CardContent, Checkbox, ErrorState, Input, Label, PageHeader, Segmented, Select, Skeleton } from "@/shared/ui";

export const Route = createFileRoute("/playbooks")({ component: Playbooks });

type Rule = {
  id: string;
  label?: string;
  when: { classes?: string[]; severities?: string[]; categories?: string[] };
  strategy: string;
  model?: string;
};
const CLASSES = ["sast", "sca", "secret", "iac", "container"] as const;

function Playbooks() {
  const { t } = useTranslation();
  const can = useCan();
  const meta = useMeta();
  const qc = useQueryClient();
  const pbs = useQuery(playbooksQuery);
  const strats = useQuery(strategiesQuery);
  const [sel, setSel] = useState<string | null>(null);
  const cur = pbs.data?.find((p) => p.key === sel) ?? pbs.data?.find((p) => p.isDefault) ?? pbs.data?.[0];
  const [rules, setRules] = useState<Rule[]>([]);
  const [fallback, setFallback] = useState<{ strategy: string; model?: string }>({ strategy: "c1-tiered" });
  const [name, setName] = useState("");
  const [desc, setDesc] = useState("");
  const [view, setView] = useState<"form" | "yaml">("form");
  useEffect(() => {
    if (cur) {
      setRules(cur.rules as Rule[]);
      setFallback(cur.fallback as never);
      setName(cur.name);
      setDesc(cur.description ?? "");
    }
  }, [cur]);
  const applyYaml = (parsed: unknown) => {
    const p = (parsed ?? {}) as { name?: unknown; description?: unknown; rules?: unknown; fallback?: unknown };
    if (typeof p.name === "string") setName(p.name);
    if (typeof p.description === "string") setDesc(p.description);
    if (Array.isArray(p.rules)) setRules(p.rules as Rule[]);
    if (p.fallback && typeof p.fallback === "object") setFallback(p.fallback as { strategy: string; model?: string });
  };
  const editable = !!cur && !cur.builtIn && can.admin;
  const strategyOptions = useMemo(
    () => [
      ...(strats.data?.builtins ?? []).map((b) => ({ value: b.key, label: b.key, hint: b.name })),
      ...(strats.data?.composed ?? []).filter((c) => c.status === "production").map((c) => ({ value: c.key, label: c.key, hint: c.name })),
    ],
    [strats.data],
  );
  const modelOptions = [
    { value: "__default", label: "Default model" },
    ...(meta.data?.models ?? []).map((m) => ({ value: m.id, label: m.label })),
  ];
  const refresh = () => void qc.invalidateQueries({ queryKey: ["playbooks"] });
  const save = useMutation({
    mutationFn: () =>
      unwrap(
        api.api.playbooks({ key: cur!.key }).put({ name, description: desc || undefined, rules: rules as never, fallback }),
      ),
    onSuccess: () => {
      toast.success(t("common.saved"));
      refresh();
    },
    onError: (e) => toast.error(errorMessage(e)),
  });
  const create = useMutation({
    mutationFn: () =>
      unwrap(
        api.api.playbooks.post({
          key: `custom-${Date.now().toString(36).slice(-6)}`,
          name: t("playbooks.newName"),
          rules: [{ id: `rule-1-${Date.now().toString(36).slice(-3)}`, when: {}, strategy: "c1-tiered" }] as never,
          fallback: { strategy: "c1-tiered" },
        }),
      ),
    onSuccess: (p) => {
      refresh();
      setSel(p.key);
    },
    onError: (e) => toast.error(errorMessage(e)),
  });
  const dup = useMutation({
    mutationFn: () =>
      unwrap(
        api.api.playbooks.post({
          key: `${cur!.key}-copy-${Date.now().toString(36).slice(-4)}`,
          name: `${cur!.name} (copy)`,
          description: cur!.description ?? undefined,
          rules: cur!.rules as never,
          fallback: cur!.fallback as never,
        }),
      ),
    onSuccess: (p) => {
      refresh();
      setSel(p.key);
    },
    onError: (e) => toast.error(errorMessage(e)),
  });
  const makeDefault = useMutation({
    mutationFn: (key: string) => unwrap(api.api.playbooks({ key }).default.post()),
    onSuccess: refresh,
    onError: (e) => toast.error(errorMessage(e)),
  });
  const del = useMutation({
    mutationFn: (key: string) => unwrap(api.api.playbooks({ key }).delete()),
    onSuccess: () => {
      setSel(null);
      refresh();
    },
    onError: (e) => toast.error(errorMessage(e)),
  });
  const upd = (i: number, r: Partial<Rule>) => setRules((rs) => rs.map((x, j) => (j === i ? { ...x, ...r } : x)));
  const move = (i: number, d: -1 | 1) =>
    setRules((rs) => {
      const n = [...rs];
      const [x] = n.splice(i, 1);
      n.splice(i + d, 0, x!);
      return n;
    });
  const toggleIn = (i: number, k: "classes" | "severities", v: string) =>
    upd(i, {
      when: {
        ...rules[i]!.when,
        [k]: (rules[i]!.when[k] ?? []).includes(v) ? rules[i]!.when[k]!.filter((y) => y !== v) : [...(rules[i]!.when[k] ?? []), v],
      },
    });

  if (pbs.isError) return <ErrorState error={pbs.error} onRetry={() => pbs.refetch()} />;
  return (
    <div className="space-y-5">
      <PageHeader
        title={t("playbooks.title")}
        description={t("playbooks.subtitle")}
        actions={
          can.admin ? (
            <Button variant="primary" loading={create.isPending} onClick={() => create.mutate()}>
              <FilePlus2 />
              {t("playbooks.new")}
            </Button>
          ) : undefined
        }
      />
      {pbs.isLoading ? (
        <Skeleton className="h-96" />
      ) : (
        <div className="grid gap-4 lg:grid-cols-[18rem_minmax(0,1fr)]">
          <Card className="h-fit p-2">
            <ul className="space-y-0.5">
              {pbs.data!.map((p) => (
                <li key={p.key}>
                  <button
                    type="button"
                    onClick={() => setSel(p.key)}
                    className={cn(
                      "flex w-full items-center gap-2 rounded-lg px-3 py-2 text-left text-sm",
                      cur?.key === p.key ? "bg-primary-soft text-primary-soft-foreground" : "hover:bg-surface-2",
                    )}
                  >
                    {p.isDefault ? <Star className="size-4 shrink-0 fill-current text-primary" /> : <span className="size-4" />}
                    <span className="min-w-0 flex-1 truncate">{p.name}</span>
                    {p.builtIn ? <Badge>{t("playbooks.builtIn")}</Badge> : null}
                  </button>
                </li>
              ))}
            </ul>
          </Card>
          {cur ? (
            <Card>
              <CardContent className="space-y-5 pt-5">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="min-w-0 flex-1 space-y-1">
                    {editable ? (
                      <Input value={name} onChange={(e) => setName(e.target.value)} className="max-w-md text-base font-medium" />
                    ) : (
                      <h2 className="text-lg font-semibold">{cur.name}</h2>
                    )}
                    <p className="text-sm text-muted-foreground">{cur.description}</p>
                  </div>
                  <div className="flex flex-wrap gap-2">
                    {can.admin ? (
                      <Button size="sm" variant="outline" loading={dup.isPending} onClick={() => dup.mutate()}>
                        <Copy />
                        {t("common.duplicate")}
                      </Button>
                    ) : null}
                    {can.admin && !cur.isDefault ? (
                      <Button size="sm" variant="outline" onClick={() => makeDefault.mutate(cur.key)}>
                        <Star />
                        {t("playbooks.makeDefault")}
                      </Button>
                    ) : null}
                    {editable && !cur.isDefault ? (
                      <Button size="sm" variant="ghost" className="text-danger" onClick={() => del.mutate(cur.key)}>
                        <Trash2 />
                        {t("common.delete")}
                      </Button>
                    ) : null}
                    {editable ? (
                      <Button size="sm" variant="primary" loading={save.isPending} onClick={() => save.mutate()}>
                        <Save />
                        {t("common.save")}
                      </Button>
                    ) : null}
                  </div>
                </div>
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <Segmented<"form" | "yaml">
                    value={view}
                    onValueChange={setView}
                    options={[
                      { value: "form", label: t("yaml.form") },
                      { value: "yaml", label: t("yaml.yaml") },
                    ]}
                  />
                  {cur.builtIn ? <p className="text-xs text-muted-foreground">{t("playbooks.builtInHint")}</p> : null}
                </div>
                {view === "yaml" ? (
                  <YamlPane
                    key={`${cur.key}:yaml`}
                    editable={editable}
                    value={
                      editable
                        ? { name, description: desc || undefined, rules, fallback }
                        : { key: cur.key, name: cur.name, description: cur.description, rules: cur.rules, fallback: cur.fallback }
                    }
                    onValidChange={applyYaml}
                  />
                ) : (
                  <>
                <div>
                  <Label>{t("playbooks.rules")}</Label>
                  <ol className="mt-2 space-y-2">
                    {rules.map((r, i) => (
                      <li key={r.id} className="rounded-xl border border-border p-3">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="grid size-6 place-items-center rounded-md bg-surface-2 text-xs font-semibold tabular">
                            {i + 1}
                          </span>
                          {editable ? (
                            <Input
                              value={r.label ?? ""}
                              onChange={(e) => upd(i, { label: e.target.value })}
                              placeholder={r.id}
                              className="h-8 max-w-xs"
                            />
                          ) : (
                            <span className="text-sm font-medium">{r.label ?? r.id}</span>
                          )}
                          {editable ? (
                            <div className="ml-auto flex gap-1">
                              <Button size="icon-sm" variant="ghost" disabled={i === 0} onClick={() => move(i, -1)} aria-label="Up">
                                <ArrowUp />
                              </Button>
                              <Button
                                size="icon-sm"
                                variant="ghost"
                                disabled={i === rules.length - 1}
                                onClick={() => move(i, 1)}
                                aria-label="Down"
                              >
                                <ArrowDown />
                              </Button>
                              <Button
                                size="icon-sm"
                                variant="ghost"
                                onClick={() => setRules((rs) => rs.filter((_, j) => j !== i))}
                                aria-label={t("common.remove")}
                              >
                                <Trash2 />
                              </Button>
                            </div>
                          ) : null}
                        </div>
                        <div className="mt-3 grid gap-3 md:grid-cols-[minmax(0,1fr)_minmax(0,16rem)]">
                          <div className="space-y-2 text-xs">
                            <div className="text-muted-foreground">{t("playbooks.when")}</div>
                            <div className="flex flex-wrap gap-1.5">
                              {CLASSES.map((c) => (
                                <label key={c} className="flex items-center gap-1">
                                  <Checkbox
                                    disabled={!editable}
                                    checked={!!r.when.classes?.includes(c)}
                                    onCheckedChange={() => toggleIn(i, "classes", c)}
                                  />
                                  {t(`enum.findingClass.${c}`)}
                                </label>
                              ))}
                            </div>
                            <div className="flex flex-wrap gap-1.5">
                              {SEVERITIES.map((s) => (
                                <label key={s} className="flex items-center gap-1">
                                  <Checkbox
                                    disabled={!editable}
                                    checked={!!r.when.severities?.includes(s)}
                                    onCheckedChange={() => toggleIn(i, "severities", s)}
                                  />
                                  <SeverityBadge severity={s} />
                                </label>
                              ))}
                            </div>
                            {!r.when.classes?.length && !r.when.severities?.length ? (
                              <span className="text-subtle-foreground">{t("playbooks.any")}</span>
                            ) : null}
                          </div>
                          <div className="space-y-2">
                            <div className="text-xs text-muted-foreground">{t("playbooks.thenDo")}</div>
                            {editable ? (
                              <Select
                                size="sm"
                                value={r.strategy}
                                onValueChange={(strategy) => upd(i, { strategy })}
                                options={strategyOptions}
                              />
                            ) : (
                              <StrategyChip strategy={r.strategy} />
                            )}
                            {editable ? (
                              <Select
                                size="sm"
                                value={r.model ?? "__default"}
                                onValueChange={(m) => upd(i, { model: m === "__default" ? undefined : m })}
                                options={modelOptions}
                              />
                            ) : r.model ? (
                              <span className="block text-xs text-muted-foreground">{r.model}</span>
                            ) : null}
                          </div>
                        </div>
                      </li>
                    ))}
                  </ol>
                  {editable ? (
                    <Button
                      size="sm"
                      variant="outline"
                      className="mt-2"
                      onClick={() =>
                        setRules((rs) => [
                          ...rs,
                          { id: `rule-${rs.length + 1}-${Date.now().toString(36).slice(-3)}`, when: {}, strategy: "c1-tiered" },
                        ])
                      }
                    >
                      <Plus />
                      {t("playbooks.addRule")}
                    </Button>
                  ) : null}
                </div>
                <div className="rounded-xl border border-dashed border-border p-3">
                  <div className="text-xs text-muted-foreground">{t("playbooks.fallback")}</div>
                  <div className="mt-2 flex flex-wrap items-center gap-2">
                    {editable ? (
                      <>
                        <div className="w-64">
                          <Select
                            size="sm"
                            value={fallback.strategy}
                            onValueChange={(strategy) => setFallback((f) => ({ ...f, strategy }))}
                            options={strategyOptions}
                          />
                        </div>
                        <div className="w-56">
                          <Select
                            size="sm"
                            value={fallback.model ?? "__default"}
                            onValueChange={(m) => setFallback((f) => ({ ...f, model: m === "__default" ? undefined : m }))}
                            options={modelOptions}
                          />
                        </div>
                      </>
                    ) : (
                      <>
                        <StrategyChip strategy={fallback.strategy} />
                        <span className="text-xs text-muted-foreground">{fallback.model}</span>
                      </>
                    )}
                  </div>
                </div>
                  </>
                )}
              </CardContent>
            </Card>
          ) : null}
        </div>
      )}
    </div>
  );
}
