import { DISPOSITION_ACTIONS, SEVERITIES } from "@agentic-security-review/domain";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { createFileRoute } from "@tanstack/react-router";
import { Lock, Plus, Power, Save, ShieldAlert, ShieldCheck, Trash2 } from "lucide-react";
import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";
import { OutcomeBadge, SeverityBadge } from "@/entities";
import { useCan } from "@/features/session/hooks";
import { SettingsNav } from "@/features/shell/settings-nav";
import { api, errorMessage, unwrap } from "@/shared/api/client";
import { qk } from "@/shared/api/keys";
import { cn } from "@/shared/lib/cn";
import {
  Badge,
  Button,
  Callout,
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  Checkbox,
  Dialog,
  ErrorState,
  Input,
  Label,
  PageHeader,
  Select,
  Skeleton,
  Slider,
  Switch,
} from "@/shared/ui";

export const Route = createFileRoute("/settings/disposition")({ component: DispositionSettings });

type Rule = { id: string; label?: string; when: { outcomes?: string[]; severities?: string[]; minConfidence?: number }; action: string };
const OUT = ["refuted_fp", "supported_tp", "hardening", "inconclusive"] as const;

function DispositionSettings() {
  const { t } = useTranslation();
  const can = useCan();
  const qc = useQueryClient();
  const q = useQuery({ queryKey: qk.disposition.policy, queryFn: () => unwrap(api.api.disposition.policy.get()) });
  const [rules, setRules] = useState<Rule[]>([]);
  const [floor, setFloor] = useState("medium");
  const [minConf, setMinConf] = useState(0.7);
  const [confirm, setConfirm] = useState(false);
  const [phrase, setPhrase] = useState("");
  const p = q.data?.policy;
  useEffect(() => {
    if (p) {
      setRules(p.rules as Rule[]);
      setFloor(p.floor);
      setMinConf(p.minConfidence);
    }
  }, [p]);
  const refresh = () => void qc.invalidateQueries({ queryKey: ["disposition"] });
  const save = useMutation({
    mutationFn: () =>
      unwrap(
        api.api.disposition.policy.put({
          name: p!.name,
          description: p!.description ?? undefined,
          rules: rules as never,
          floor: floor as never,
          minConfidence: minConf,
        }),
      ),
    onSuccess: () => {
      toast.success(t("common.saved"));
      refresh();
    },
    onError: (e) => toast.error(errorMessage(e)),
  });
  const mode = useMutation({
    mutationFn: (m: "shadow" | "live") => unwrap(api.api.disposition.mode.post({ mode: m, confirm: m === "live" ? phrase : undefined })),
    onSuccess: () => {
      setConfirm(false);
      setPhrase("");
      refresh();
    },
    onError: (e) => toast.error(errorMessage(e)),
  });
  const kill = useMutation({
    mutationFn: (engaged: boolean) => unwrap(api.api.disposition["kill-switch"].post({ engaged })),
    onSuccess: refresh,
    onError: (e) => toast.error(errorMessage(e)),
  });
  const upd = (i: number, r: Partial<Rule>) => setRules((rs) => rs.map((x, j) => (j === i ? { ...x, ...r } : x)));
  const tog = (i: number, k: "outcomes" | "severities", v: string) =>
    upd(i, {
      when: {
        ...rules[i]!.when,
        [k]: (rules[i]!.when[k] ?? []).includes(v) ? rules[i]!.when[k]!.filter((y) => y !== v) : [...(rules[i]!.when[k] ?? []), v],
      },
    });
  const admin = can.admin;

  return (
    <div className="space-y-5">
      <PageHeader title={t("settings.title")} />
      <SettingsNav />
      {q.isError ? (
        <ErrorState error={q.error} />
      ) : !q.data || !p ? (
        <Skeleton className="h-96" />
      ) : (
        <>
          <p className="text-sm text-muted-foreground">{t("settings.policy.subtitle")}</p>
          <div className="grid gap-4 lg:grid-cols-2">
            <Card className={cn(p.mode === "live" && "border-danger/40")}>
              <CardHeader>
                <CardTitle>{t("settings.policy.mode")}</CardTitle>
                <Badge variant={q.data.effectiveLive ? "danger" : "success"}>
                  {q.data.effectiveLive ? t("settings.policy.effectiveLive") : t("settings.policy.effectiveShadow")}
                </Badge>
              </CardHeader>
              <CardContent className="space-y-3">
                <div className="grid grid-cols-2 gap-2">
                  {(["shadow", "live"] as const).map((m) => (
                    <button
                      key={m}
                      type="button"
                      disabled={!admin}
                      onClick={() => (m === "live" ? setConfirm(true) : mode.mutate("shadow"))}
                      aria-pressed={p.mode === m}
                      className={cn(
                        "rounded-xl border p-3 text-left transition-colors disabled:cursor-not-allowed",
                        p.mode === m
                          ? m === "live"
                            ? "border-danger bg-danger/8"
                            : "border-primary bg-primary-soft/50"
                          : "border-border hover:border-border-strong",
                      )}
                    >
                      <div className="flex items-center gap-2 font-medium">
                        {m === "live" ? <ShieldAlert className="size-4 text-danger" /> : <ShieldCheck className="size-4 text-success" />}
                        {t(`settings.policy.${m}`)}
                      </div>
                      <p className="mt-1 text-xs text-muted-foreground">{t(`settings.policy.${m}Help`)}</p>
                    </button>
                  ))}
                </div>
              </CardContent>
            </Card>
            <Card className={cn(!q.data.killSwitch && "border-danger/40")}>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Power className="size-4" />
                  {t("settings.policy.killSwitch")}
                </CardTitle>
                <Switch
                  disabled={!admin}
                  checked={q.data.killSwitch}
                  onCheckedChange={(v) => kill.mutate(v)}
                  aria-label={t("settings.policy.killSwitch")}
                />
              </CardHeader>
              <CardContent>
                <p className="text-sm">{q.data.killSwitch ? t("settings.policy.killEngaged") : t("settings.policy.killReleased")}</p>
                <p className="mt-1 text-xs text-muted-foreground">
                  Engaged = nothing is written to SSC / IQ whatever the policy says. Default: engaged.
                </p>
              </CardContent>
            </Card>
          </div>
          <Card>
            <CardHeader>
              <CardTitle>{t("settings.policy.rules")}</CardTitle>
              {admin ? (
                <Button size="sm" variant="primary" loading={save.isPending} onClick={() => save.mutate()}>
                  <Save />
                  {t("common.save")}
                </Button>
              ) : null}
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="grid gap-4 sm:grid-cols-2">
                <div className="space-y-1.5">
                  <Label>{t("settings.policy.floor")}</Label>
                  <Select
                    disabled={!admin}
                    value={floor}
                    onValueChange={setFloor}
                    options={SEVERITIES.map((s) => ({ value: s, label: <SeverityBadge severity={s} /> }))}
                  />
                </div>
                <div className="space-y-1.5">
                  <Label>
                    {t("settings.policy.minConfidence")} <span className="tabular text-muted-foreground">{Math.round(minConf * 100)}%</span>
                  </Label>
                  <Slider value={minConf} onValueChange={setMinConf} aria-label={t("settings.policy.minConfidence")} />
                </div>
              </div>
              <ol className="space-y-2">
                {rules.map((r, i) => (
                  <li key={r.id} className="grid gap-3 rounded-xl border border-border p-3 lg:grid-cols-[minmax(0,1fr)_16rem_auto]">
                    <div className="space-y-2">
                      {admin ? (
                        <Input
                          value={r.label ?? ""}
                          onChange={(e) => upd(i, { label: e.target.value })}
                          placeholder={r.id}
                          className="h-8"
                        />
                      ) : (
                        <div className="text-sm font-medium">{r.label ?? r.id}</div>
                      )}
                      <div className="flex flex-wrap gap-2 text-xs">
                        {OUT.map((o) => (
                          <label key={o} className="flex items-center gap-1">
                            <Checkbox
                              disabled={!admin}
                              checked={!!r.when.outcomes?.includes(o)}
                              onCheckedChange={() => tog(i, "outcomes", o)}
                            />
                            <OutcomeBadge outcome={o} />
                          </label>
                        ))}
                      </div>
                      <div className="flex flex-wrap gap-2 text-xs">
                        {SEVERITIES.map((s) => (
                          <label key={s} className="flex items-center gap-1">
                            <Checkbox
                              disabled={!admin}
                              checked={!!r.when.severities?.includes(s)}
                              onCheckedChange={() => tog(i, "severities", s)}
                            />
                            <SeverityBadge severity={s} />
                          </label>
                        ))}
                      </div>
                    </div>
                    <div className="space-y-1.5">
                      <div className="text-xs text-muted-foreground">{t("settings.policy.thenDo")}</div>
                      <Select
                        size="sm"
                        disabled={!admin}
                        value={r.action}
                        onValueChange={(action) => upd(i, { action })}
                        options={DISPOSITION_ACTIONS.map((a) => ({ value: a, label: t(`enum.dispositionAction.${a}`) }))}
                      />
                      <Input
                        disabled={!admin}
                        type="number"
                        step={0.05}
                        min={0}
                        max={1}
                        className="h-8"
                        placeholder="min confidence"
                        value={r.when.minConfidence ?? ""}
                        onChange={(e) =>
                          upd(i, { when: { ...r.when, minConfidence: e.target.value === "" ? undefined : Number(e.target.value) } })
                        }
                      />
                    </div>
                    {admin ? (
                      <Button
                        size="icon-sm"
                        variant="ghost"
                        onClick={() => setRules((rs) => rs.filter((_, j) => j !== i))}
                        aria-label={t("common.remove")}
                      >
                        <Trash2 />
                      </Button>
                    ) : null}
                  </li>
                ))}
              </ol>
              {admin ? (
                <Button
                  size="sm"
                  variant="outline"
                  onClick={() =>
                    setRules((rs) => [
                      ...rs,
                      { id: `rule-${Date.now().toString(36).slice(-4)}`, when: { outcomes: ["refuted_fp"] }, action: "require_approval" },
                    ])
                  }
                >
                  <Plus />
                  {t("settings.policy.addRule")}
                </Button>
              ) : null}
            </CardContent>
          </Card>
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Lock className="size-4" />
                {t("settings.policy.rails")}
              </CardTitle>
            </CardHeader>
            <CardContent>
              <ul className="grid gap-2 md:grid-cols-2">
                {q.data.rails.map((r) => (
                  <li key={r.id} className="rounded-lg bg-surface-2 p-3">
                    <div className="flex items-center gap-2 text-sm font-medium">
                      <Lock className="size-3.5 text-subtle-foreground" />
                      {r.title}
                    </div>
                    <p className="mt-1 text-xs text-muted-foreground">{r.detail}</p>
                  </li>
                ))}
              </ul>
            </CardContent>
          </Card>
        </>
      )}
      <Dialog
        open={confirm}
        onOpenChange={setConfirm}
        title={t("settings.policy.confirmTitle")}
        description={t("settings.policy.confirmBody", { phrase: q.data?.liveConfirmation ?? "" })}
        footer={
          <>
            <Button variant="ghost" onClick={() => setConfirm(false)}>
              {t("common.cancel")}
            </Button>
            <Button
              variant="danger"
              disabled={phrase !== q.data?.liveConfirmation}
              loading={mode.isPending}
              onClick={() => mode.mutate("live")}
            >
              {t("settings.policy.goLive")}
            </Button>
          </>
        }
      >
        <Callout tone="danger">
          Live mode writes to Fortify SSC (audit + suppress) and the OSS ledger for allowed actions. Sonatype IQ waivers stay refused until
          owner/violation resolution is implemented.
        </Callout>
        <Input
          value={phrase}
          onChange={(e) => setPhrase(e.target.value)}
          placeholder={q.data?.liveConfirmation}
          className="font-mono"
          aria-label="Confirmation phrase"
        />
      </Dialog>
    </div>
  );
}
