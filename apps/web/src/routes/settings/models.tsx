import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { createFileRoute } from "@tanstack/react-router";
import { CheckCircle2, Pencil, Plus, Save, Trash2, XCircle } from "lucide-react";
import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";
import { useCan, useMeta } from "@/features/session/hooks";
import { SettingsNav } from "@/features/shell/settings-nav";
import { api, errorMessage, unwrap } from "@/shared/api/client";
import { qk } from "@/shared/api/keys";
import { Badge, Button, Card, CardContent, CardHeader, CardTitle, Dialog, Input, Label, PageHeader, Select, Skeleton, Switch } from "@/shared/ui";

export const Route = createFileRoute("/settings/models")({ component: ModelSettings });

const CATEGORIES = [
  { value: "gateway", label: "AI gateway (OpenAI-compatible)" },
  { value: "openai", label: "OpenAI" },
  { value: "anthropic", label: "Anthropic (Claude)" },
  { value: "gemini", label: "Google Gemini" },
];
const needsEndpoint = (c: string) => c === "gateway" || c === "openai";

type ProviderForm = { id?: string; category: string; label: string; baseUrl: string; apiKey: string; codeEgress: boolean };
const EMPTY_PROVIDER: ProviderForm = { category: "gateway", label: "", baseUrl: "", apiKey: "", codeEgress: false };
type ModelForm = { providerId: string; modelName: string; label: string; temperature: string };
const EMPTY_MODEL: ModelForm = { providerId: "", modelName: "", label: "", temperature: "" };

function ModelSettings() {
  const { t } = useTranslation();
  const can = useCan();
  const qc = useQueryClient();
  const meta = useMeta();
  const s = useQuery({ queryKey: qk.settings, queryFn: () => unwrap(api.api.settings.get()) });
  const [gate, setGate] = useState({ minFpAgreePct: 90, maxFalseAlarmPct: 5, minScored: 20, sampleSize: 60 });
  const [model, setModel] = useState("gpt-oss-120b");
  useEffect(() => {
    if (s.data) {
      setGate(s.data.promotion);
      setModel(s.data.defaultModel);
    }
  }, [s.data]);
  const saveGate = useMutation({
    mutationFn: () => unwrap(api.api.settings.patch({ defaultModel: model, promotion: gate })),
    onSuccess: () => {
      toast.success(t("common.saved"));
      void qc.invalidateQueries({ queryKey: ["settings"] });
      void qc.invalidateQueries({ queryKey: ["meta"] });
    },
    onError: (e) => toast.error(errorMessage(e)),
  });

  // --- registry: provider connections + custom models ---
  const providers = useQuery({ queryKey: ["providers"], queryFn: () => unwrap(api.api.settings.providers.get()), enabled: can.admin });
  const models = useQuery({ queryKey: ["cmodels"], queryFn: () => unwrap(api.api.settings.models.get()), enabled: can.admin });
  const afterReg = () => {
    void qc.invalidateQueries({ queryKey: ["providers"] });
    void qc.invalidateQueries({ queryKey: ["cmodels"] });
    void qc.invalidateQueries({ queryKey: ["meta"] });
  };

  const [provOpen, setProvOpen] = useState(false);
  const [pForm, setPForm] = useState<ProviderForm>(EMPTY_PROVIDER);
  const saveProvider = useMutation({
    mutationFn: (f: ProviderForm) =>
      f.id
        ? unwrap(api.api.settings.providers({ id: f.id }).put({ label: f.label, baseUrl: f.baseUrl || null, codeEgress: f.codeEgress, apiKey: f.apiKey || undefined }))
        : unwrap(api.api.settings.providers.post({ category: f.category, label: f.label, baseUrl: f.baseUrl || null, codeEgress: f.codeEgress, apiKey: f.apiKey || undefined })),
    onSuccess: () => {
      toast.success(t("common.saved"));
      setProvOpen(false);
      afterReg();
    },
    onError: (e) => toast.error(errorMessage(e)),
  });
  const delProvider = useMutation({
    mutationFn: (id: string) => unwrap(api.api.settings.providers({ id }).delete()),
    onSuccess: afterReg,
    onError: (e) => toast.error(errorMessage(e)),
  });

  const [modelOpen, setModelOpen] = useState(false);
  const [mForm, setMForm] = useState<ModelForm>(EMPTY_MODEL);
  const saveModel = useMutation({
    mutationFn: (f: ModelForm) =>
      unwrap(api.api.settings.models.post({ providerId: f.providerId, modelName: f.modelName, label: f.label || undefined, temperature: f.temperature ? Number(f.temperature) : undefined })),
    onSuccess: () => {
      toast.success(t("common.saved"));
      setModelOpen(false);
      afterReg();
    },
    onError: (e) => toast.error(errorMessage(e)),
  });
  const delModel = useMutation({
    mutationFn: (id: string) => unwrap(api.api.settings.models({ id }).delete()),
    onSuccess: afterReg,
    onError: (e) => toast.error(errorMessage(e)),
  });

  const openAddProvider = () => { setPForm(EMPTY_PROVIDER); setProvOpen(true); };
  const openEditProvider = (p: NonNullable<typeof providers.data>[number]) =>
    { setPForm({ id: p.id, category: p.category, label: p.label, baseUrl: p.baseUrl ?? "", apiKey: "", codeEgress: p.codeEgress }); setProvOpen(true); };
  const openAddModel = () => { setMForm({ ...EMPTY_MODEL, providerId: providers.data?.[0]?.id ?? "" }); setModelOpen(true); };

  const m = meta.data;
  const provList = providers.data ?? [];
  return (
    <div className="space-y-5">
      <PageHeader title={t("settings.title")} />
      <SettingsNav />
      <p className="text-sm text-muted-foreground">{t("settings.modelsPage.subtitle")}</p>
      {!m || !s.data ? (
        <Skeleton className="h-80" />
      ) : (
        <div className="space-y-4">
          <div className="grid gap-4 lg:grid-cols-2">
            <Card>
              <CardHeader>
                <CardTitle>Models</CardTitle>
                <div className="flex gap-2 text-xs">
                  <Badge>
                    {t("settings.modelsPage.workers")}: {m.capabilities.analysisWorkers}
                  </Badge>
                  <Badge variant={m.capabilities.paidProviders ? "danger" : "neutral"}>
                    {t("settings.modelsPage.paid")}: {m.capabilities.paidProviders ? "on" : "off"}
                  </Badge>
                </div>
              </CardHeader>
              <CardContent>
                <ul className="divide-y divide-border/70">
                  {m.models.map((x) => (
                    <li key={x.id} className="flex items-start gap-3 py-2.5">
                      {x.available ? (
                        <CheckCircle2 className="mt-0.5 size-4 text-success" />
                      ) : (
                        <XCircle className="mt-0.5 size-4 text-subtle-foreground" />
                      )}
                      <div className="min-w-0">
                        <div className="text-sm font-medium">
                          {x.label} <span className="font-mono text-xs text-muted-foreground">{x.provider === "trusted-gateway" ? "gateway" : x.provider}</span>
                        </div>
                        <div className="text-xs text-muted-foreground">{x.available ? x.note : x.reason}</div>
                      </div>
                    </li>
                  ))}
                </ul>
              </CardContent>
            </Card>
            <Card>
              <CardHeader>
                <CardTitle>{t("settings.modelsPage.gate")}</CardTitle>
                {can.admin ? (
                  <Button size="sm" variant="primary" loading={saveGate.isPending} onClick={() => saveGate.mutate()}>
                    <Save />
                    {t("common.save")}
                  </Button>
                ) : null}
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="space-y-1.5">
                  <Label>{t("settings.modelsPage.defaultModel")}</Label>
                  <Select
                    disabled={!can.admin}
                    value={model}
                    onValueChange={setModel}
                    options={m.models.filter((x) => x.provider !== "mock").map((x) => ({ value: x.id, label: x.label }))}
                  />
                </div>
                <div className="grid grid-cols-2 gap-3">
                  {(
                    [
                      ["minFpAgreePct", "Min FP-agree %"],
                      ["maxFalseAlarmPct", "Max false alarm %"],
                      ["minScored", "Min labelled findings scored"],
                      ["sampleSize", "Benchmark sample size"],
                    ] as const
                  ).map(([k, label]) => (
                    <div key={k} className="space-y-1.5">
                      <Label htmlFor={k}>{label}</Label>
                      <Input
                        id={k}
                        type="number"
                        disabled={!can.admin}
                        value={gate[k]}
                        onChange={(e) => setGate((g) => ({ ...g, [k]: Number(e.target.value) }))}
                      />
                    </div>
                  ))}
                </div>
                <p className="text-xs text-muted-foreground">{t("studio.gate.caveat")}</p>
              </CardContent>
            </Card>
          </div>

          {can.admin ? (
            <>
              {/* Provider connections */}
              <Card>
                <CardHeader>
                  <CardTitle>{t("settings.modelsPage.providers")}</CardTitle>
                  <Button size="sm" variant="outline" onClick={openAddProvider}>
                    <Plus />
                    {t("settings.modelsPage.addProvider")}
                  </Button>
                </CardHeader>
                <CardContent>
                  {provList.length ? (
                    <ul className="divide-y divide-border/70">
                      {provList.map((p) => (
                        <li key={p.id} className="flex items-center justify-between gap-3 py-2.5">
                          <div className="min-w-0">
                            <div className="flex items-center gap-2 text-sm font-medium">
                              {p.label}
                              <Badge variant="neutral">{CATEGORIES.find((c) => c.value === p.category)?.label ?? p.category}</Badge>
                            </div>
                            <div className="mt-0.5 flex flex-wrap items-center gap-1.5 text-xs text-muted-foreground">
                              {p.baseUrl ? <span className="truncate font-mono">{p.baseUrl}</span> : null}
                              <Badge variant={p.hasKey ? "success" : "warning"}>{p.hasKey ? t("settings.modelsPage.keySet") : t("settings.modelsPage.noKey")}</Badge>
                              <Badge variant={p.codeEgress ? "primary" : "neutral"}>{p.codeEgress ? t("settings.modelsPage.egressOn") : t("settings.modelsPage.egressOff")}</Badge>
                              {p.modelCount ? <span>· {p.modelCount} model{p.modelCount === 1 ? "" : "s"}</span> : null}
                            </div>
                          </div>
                          <div className="flex shrink-0 items-center gap-1">
                            <Button size="sm" variant="ghost" onClick={() => openEditProvider(p)}>
                              <Pencil />
                              {t("common.edit")}
                            </Button>
                            <Button
                              size="icon-sm"
                              variant="ghost"
                              className="text-danger"
                              aria-label={t("common.remove")}
                              onClick={() => { if (window.confirm(t("settings.modelsPage.removeConfirm", { name: p.label }))) delProvider.mutate(p.id); }}
                            >
                              <Trash2 />
                            </Button>
                          </div>
                        </li>
                      ))}
                    </ul>
                  ) : (
                    <p className="py-2 text-sm text-muted-foreground">{t("settings.modelsPage.noProviders")}</p>
                  )}
                </CardContent>
              </Card>

              {/* Custom models */}
              <Card>
                <CardHeader>
                  <CardTitle>{t("settings.modelsPage.customModels")}</CardTitle>
                  <Button size="sm" variant="outline" disabled={!provList.length} onClick={openAddModel}>
                    <Plus />
                    {t("settings.modelsPage.addModel")}
                  </Button>
                </CardHeader>
                <CardContent>
                  {!provList.length ? (
                    <p className="py-2 text-sm text-muted-foreground">{t("settings.modelsPage.addProviderFirst")}</p>
                  ) : models.data?.length ? (
                    <ul className="divide-y divide-border/70">
                      {models.data.map((md) => (
                        <li key={md.id} className="flex items-center justify-between gap-3 py-2.5">
                          <div className="min-w-0">
                            <div className="text-sm font-medium">{md.label}</div>
                            <div className="text-xs text-muted-foreground">
                              {t("settings.modelsPage.pickProvider")} {md.providerLabel} · <span className="font-mono">{md.modelName}</span>
                            </div>
                          </div>
                          <Button
                            size="icon-sm"
                            variant="ghost"
                            className="text-danger"
                            aria-label={t("common.remove")}
                            onClick={() => { if (window.confirm(t("settings.modelsPage.removeConfirm", { name: md.label }))) delModel.mutate(md.id); }}
                          >
                            <Trash2 />
                          </Button>
                        </li>
                      ))}
                    </ul>
                  ) : (
                    <p className="py-2 text-sm text-muted-foreground">{t("settings.modelsPage.noModels")}</p>
                  )}
                </CardContent>
              </Card>

              {/* Add / edit provider dialog */}
              <Dialog
                open={provOpen}
                onOpenChange={setProvOpen}
                title={pForm.id ? t("settings.modelsPage.editProvider") : t("settings.modelsPage.addProvider")}
                footer={
                  <>
                    <Button variant="ghost" onClick={() => setProvOpen(false)}>{t("common.cancel")}</Button>
                    <Button variant="primary" loading={saveProvider.isPending} disabled={!pForm.label.trim()} onClick={() => saveProvider.mutate(pForm)}>
                      <Save />
                      {t("common.save")}
                    </Button>
                  </>
                }
              >
                <div className="space-y-3">
                  <div className="space-y-1.5">
                    <Label>{t("settings.modelsPage.category")}</Label>
                    {pForm.id ? (
                      <div className="text-sm">{CATEGORIES.find((c) => c.value === pForm.category)?.label}</div>
                    ) : (
                      <Select value={pForm.category} onValueChange={(category) => setPForm((f) => ({ ...f, category }))} options={CATEGORIES} />
                    )}
                  </div>
                  <div className="space-y-1.5">
                    <Label htmlFor="p-label">{t("settings.modelsPage.connName")}</Label>
                    <Input id="p-label" value={pForm.label} onChange={(e) => setPForm((f) => ({ ...f, label: e.target.value }))} placeholder="e.g. Internal gateway" />
                  </div>
                  {needsEndpoint(pForm.category) ? (
                    <div className="space-y-1.5">
                      <Label htmlFor="p-url">{t("settings.modelsPage.endpoint")}</Label>
                      <Input id="p-url" value={pForm.baseUrl} onChange={(e) => setPForm((f) => ({ ...f, baseUrl: e.target.value }))} placeholder="https://…/v1" />
                    </div>
                  ) : null}
                  <div className="space-y-1.5">
                    <Label htmlFor="p-key">{t("settings.modelsPage.apiKey")}</Label>
                    <Input
                      id="p-key"
                      type="password"
                      autoComplete="off"
                      value={pForm.apiKey}
                      onChange={(e) => setPForm((f) => ({ ...f, apiKey: e.target.value }))}
                      placeholder={t(pForm.id ? "settings.modelsPage.apiKeyReplace" : "settings.modelsPage.apiKeyPaste")}
                    />
                  </div>
                  <label className="flex items-start gap-2.5">
                    <Switch checked={pForm.codeEgress} onCheckedChange={(codeEgress) => setPForm((f) => ({ ...f, codeEgress }))} />
                    <span className="text-sm">
                      {t("settings.modelsPage.codeEgress")}
                      <span className="block text-xs text-muted-foreground">{t("settings.modelsPage.codeEgressHint")}</span>
                    </span>
                  </label>
                </div>
              </Dialog>

              {/* Add model dialog */}
              <Dialog
                open={modelOpen}
                onOpenChange={setModelOpen}
                title={t("settings.modelsPage.addModel")}
                footer={
                  <>
                    <Button variant="ghost" onClick={() => setModelOpen(false)}>{t("common.cancel")}</Button>
                    <Button variant="primary" loading={saveModel.isPending} disabled={!mForm.providerId || !mForm.modelName.trim()} onClick={() => saveModel.mutate(mForm)}>
                      <Save />
                      {t("common.save")}
                    </Button>
                  </>
                }
              >
                <div className="space-y-3">
                  <div className="space-y-1.5">
                    <Label>{t("settings.modelsPage.pickProvider")}</Label>
                    <Select
                      value={mForm.providerId}
                      onValueChange={(providerId) => setMForm((f) => ({ ...f, providerId }))}
                      options={provList.map((p) => ({ value: p.id, label: p.label }))}
                    />
                  </div>
                  <div className="space-y-1.5">
                    <Label htmlFor="m-name">{t("settings.modelsPage.modelName")}</Label>
                    <Input id="m-name" value={mForm.modelName} onChange={(e) => setMForm((f) => ({ ...f, modelName: e.target.value }))} placeholder="gpt-4o" />
                    <p className="text-xs text-muted-foreground">{t("settings.modelsPage.modelNameHint")}</p>
                  </div>
                  <div className="grid grid-cols-2 gap-3">
                    <div className="space-y-1.5">
                      <Label htmlFor="m-label">{t("settings.modelsPage.modelLabel")}</Label>
                      <Input id="m-label" value={mForm.label} onChange={(e) => setMForm((f) => ({ ...f, label: e.target.value }))} placeholder={mForm.modelName || "—"} />
                    </div>
                    <div className="space-y-1.5">
                      <Label htmlFor="m-temp">{t("settings.modelsPage.temperature")}</Label>
                      <Input id="m-temp" type="number" step="0.1" min="0" max="2" value={mForm.temperature} onChange={(e) => setMForm((f) => ({ ...f, temperature: e.target.value }))} placeholder="—" />
                    </div>
                  </div>
                </div>
              </Dialog>
            </>
          ) : null}
        </div>
      )}
    </div>
  );
}
