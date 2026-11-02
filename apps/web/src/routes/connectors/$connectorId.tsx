import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { createFileRoute, Link, useNavigate } from "@tanstack/react-router";
import { ChevronLeft, FolderGit2, KeyRound, PlugZap, RefreshCw, Save, Trash2 } from "lucide-react";
import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";
import { JobStatusIcon, Monogram, StatusDot } from "@/entities";
import { connectorQuery } from "@/features/connectors/queries";
import { initialValues, SchemaForm, type Values } from "@/features/connectors/schema-form";
import { useCan } from "@/features/session/hooks";
import { api, errorMessage, unwrap } from "@/shared/api/client";
import { fmtDate, fmtDuration, fmtNumber, fmtRelative } from "@/shared/lib/format";
import {
  Badge,
  Button,
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  CodeSnippet,
  Dialog,
  ErrorState,
  Label,
  SecretValue,
  Sheet,
  Skeleton,
  Switch,
} from "@/shared/ui";

export const Route = createFileRoute("/connectors/$connectorId")({ component: ConnectorPage });

function ConnectorPage() {
  const { t } = useTranslation();
  const { connectorId } = Route.useParams();
  const can = useCan();
  const qc = useQueryClient();
  const navigate = useNavigate();
  const q = useQuery({
    ...connectorQuery(connectorId),
    refetchInterval: (x) => (x.state.data?.syncs.some((s) => s.status === "queued" || s.status === "running") ? 2000 : false),
  });
  const [values, setValues] = useState<Values>({});
  const [secrets, setSecrets] = useState<Record<string, string>>({});
  const [token, setToken] = useState<string | null>(null);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [log, setLog] = useState<string | null>(null);
  const c = q.data?.connector;
  const def = c?.definition;
  useEffect(() => {
    if (def && c) setValues(initialValues(def.fields, c.config as Values));
  }, [def, c]);
  const refresh = () => void qc.invalidateQueries({ queryKey: ["connectors"] });
  const save = useMutation({
    mutationFn: () =>
      unwrap(api.api.connectors({ id: connectorId }).patch({ config: values, secrets: Object.keys(secrets).length ? secrets : undefined })),
    onSuccess: () => {
      setSecrets({});
      toast.success(t("common.saved"));
      refresh();
    },
    onError: (e) => toast.error(errorMessage(e)),
  });
  const toggle = useMutation({
    mutationFn: (enabled: boolean) => unwrap(api.api.connectors({ id: connectorId }).patch({ enabled })),
    onSuccess: refresh,
    onError: (e) => toast.error(errorMessage(e)),
  });
  const sync = useMutation({
    mutationFn: (kind: "sync" | "test") =>
      kind === "sync"
        ? unwrap(api.api.connectors({ id: connectorId }).sync.post())
        : unwrap(api.api.connectors({ id: connectorId }).test.post()),
    onSuccess: refresh,
    onError: (e) => toast.error(errorMessage(e)),
  });
  const rotate = useMutation({
    mutationFn: () => unwrap(api.api.connectors({ id: connectorId })["rotate-token"].post()),
    onSuccess: (r) => setToken(r.ingestToken),
    onError: (e) => toast.error(errorMessage(e)),
  });
  const discover = useMutation({
    mutationFn: () => unwrap(api.api.connectors({ id: connectorId }).discover.post()),
    onSuccess: (r) => {
      toast.success(t("connectors.discoverDone", { matched: String(r.matched), unmatched: String(r.unmatched.length) }));
      refresh();
    },
    onError: (e) => toast.error(errorMessage(e)),
  });
  const del = useMutation({
    mutationFn: () => unwrap(api.api.connectors({ id: connectorId }).delete()),
    onSuccess: () => {
      refresh();
      void navigate({ to: "/connectors" });
    },
    onError: (e) => toast.error(errorMessage(e)),
  });

  if (q.isLoading) return <Skeleton className="h-96" />;
  if (q.isError || !q.data || !c || !def) return <ErrorState error={q.error} onRetry={() => q.refetch()} />;
  const syncLog = q.data.syncs.find((s) => s.id === log);
  return (
    <div className="space-y-5">
      <Link to="/connectors" className="inline-flex items-center gap-1 text-sm text-muted-foreground hover:text-foreground">
        <ChevronLeft className="size-4" />
        {t("connectors.title")}
      </Link>
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="flex items-center gap-3">
          <Monogram text={def.monogram} />
          <div>
            <h1 className="flex items-center gap-2 text-xl font-semibold">
              {c.name}
              <StatusDot status={c.enabled ? c.status : "disabled"} pulse />
            </h1>
            <p className="text-sm text-muted-foreground">
              {def.name} · {t(`connectors.status.${(c.enabled ? c.status : "disabled") as "healthy"}`)}
              {c.lastSyncAt ? ` · ${t("connectors.lastSync", { when: fmtRelative(c.lastSyncAt) })}` : ""}
            </p>
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {can.admin ? (
            <label className="flex items-center gap-2 text-sm">
              {c.enabled ? t("common.enabled") : t("common.disabled")}
              <Switch checked={c.enabled} onCheckedChange={(v) => toggle.mutate(v)} />
            </label>
          ) : null}
          {def.capabilities.test && can.admin ? (
            <Button variant="outline" loading={sync.isPending && sync.variables === "test"} onClick={() => sync.mutate("test")}>
              <PlugZap />
              {t("connectors.test")}
            </Button>
          ) : null}
          {c.definitionKey === "gitlab" && can.admin ? (
            <Button variant="outline" loading={discover.isPending} onClick={() => discover.mutate()}>
              <FolderGit2 />
              {t("connectors.mapRepos")}
            </Button>
          ) : null}
          {def.capabilities.sync && can.analyze ? (
            <Button variant="primary" loading={sync.isPending && sync.variables === "sync"} onClick={() => sync.mutate("sync")}>
              <RefreshCw />
              {t("connectors.syncNow")}
            </Button>
          ) : null}
        </div>
      </div>
      {c.lastError ? <p className="rounded-lg border border-danger/30 bg-danger/6 px-3 py-2 text-sm text-danger">{c.lastError}</p> : null}
      <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_minmax(0,1fr)]">
        <Card>
          <CardHeader>
            <CardTitle>{t("connectors.configure")}</CardTitle>
            {can.admin ? (
              <Button size="sm" variant="primary" loading={save.isPending} onClick={() => save.mutate()}>
                <Save />
                {t("common.save")}
              </Button>
            ) : null}
          </CardHeader>
          <CardContent className="space-y-4">
            {def.fields.length ? (
              <SchemaForm
                fields={def.fields}
                values={values}
                onChange={setValues}
                secrets={secrets}
                onSecret={(f, v) => setSecrets((s) => ({ ...s, [f]: v }))}
                secretState={Object.fromEntries(c.secrets.map((s) => [s.field, { set: s.set, hint: s.hint }]))}
                disabled={!can.admin}
              />
            ) : (
              <p className="text-sm text-muted-foreground">—</p>
            )}
            {c.secrets.length ? (
              <div>
                <Label>{t("connectors.secrets")}</Label>
                <ul className="mt-1.5 space-y-1 text-sm">
                  {c.secrets.map((s) => (
                    <li key={s.field} className="flex items-center gap-2">
                      <KeyRound className="size-3.5 text-muted-foreground" />
                      {s.label}
                      <Badge variant={s.set ? "success" : "warning"}>
                        {s.set ? `${t("connectors.secretSet")} ${s.hint ?? ""}` : t("connectors.secretMissing")}
                      </Badge>
                    </li>
                  ))}
                </ul>
              </div>
            ) : null}
          </CardContent>
        </Card>
        <div className="space-y-4">
          {q.data.ciSnippet ? (
            <Card>
              <CardHeader>
                <CardTitle>{t("connectors.snippet")}</CardTitle>
                {can.admin ? (
                  <Button size="sm" variant="outline" loading={rotate.isPending} onClick={() => rotate.mutate()}>
                    <KeyRound />
                    {t("connectors.rotate")}
                  </Button>
                ) : null}
              </CardHeader>
              <CardContent className="space-y-3">
                {token ? (
                  <div className="space-y-1">
                    <SecretValue value={token} />
                    <p className="text-xs text-muted-foreground">{t("connectors.tokenOnce")}</p>
                  </div>
                ) : (
                  <p className="text-sm text-muted-foreground">
                    {t("connectors.token")}: <code>{c.ingestTokenHint}</code> · {t("connectors.repoGrants")}:{" "}
                    <code>{c.repoGrants.join(", ")}</code>
                  </p>
                )}
                <div className="text-xs text-muted-foreground">
                  {t("connectors.endpoint")}: <code className="break-all">{q.data.endpoint}</code>
                </div>
                <CodeSnippet code={q.data.ciSnippet} />
              </CardContent>
            </Card>
          ) : null}
          <Card>
            <CardHeader>
              <CardTitle>{t("connectors.history")}</CardTitle>
            </CardHeader>
            <CardContent>
              {!q.data.syncs.length ? (
                <p className="text-sm text-muted-foreground">—</p>
              ) : (
                <ul className="divide-y divide-border/70">
                  {q.data.syncs.map((s) => {
                    const st = s.stats as { observations?: number; findings?: number; test?: { message?: string } };
                    const ms = s.finishedAt && s.startedAt ? new Date(s.finishedAt).getTime() - new Date(s.startedAt).getTime() : null;
                    return (
                      <li key={s.id} className="flex flex-wrap items-center gap-2 py-2 text-sm">
                        <JobStatusIcon status={s.status === "succeeded" ? "succeeded" : s.status} />
                        <Badge>{s.trigger}</Badge>
                        <span className="min-w-0 flex-1 truncate text-xs text-muted-foreground">
                          {s.error ??
                            st.test?.message ??
                            (st.observations != null
                              ? `${fmtNumber(st.observations)} observations · ${fmtNumber(st.findings)} new findings`
                              : "")}
                        </span>
                        <span className="text-xs text-subtle-foreground tabular">
                          {fmtDuration(ms)} · {fmtDate(s.createdAt)}
                        </span>
                        {s.log.length ? (
                          <Button size="sm" variant="ghost" onClick={() => setLog(s.id)}>
                            {t("connectors.log")}
                          </Button>
                        ) : null}
                      </li>
                    );
                  })}
                </ul>
              )}
            </CardContent>
          </Card>
          {can.admin ? (
            <Button variant="ghost" className="text-danger" onClick={() => setConfirmDelete(true)}>
              <Trash2 />
              {t("common.delete")}
            </Button>
          ) : null}
        </div>
      </div>
      <Sheet open={!!log} onOpenChange={(o) => !o && setLog(null)} title={t("connectors.log")}>
        <ol className="space-y-1 p-4 font-mono text-[12px]">
          {syncLog?.log.map((l, i) => (
            <li key={i} className={l.level === "error" ? "text-danger" : l.level === "warn" ? "text-warning" : "text-muted-foreground"}>
              <span className="text-subtle-foreground">{l.at.slice(11, 19)}</span> {l.message}
            </li>
          ))}
        </ol>
      </Sheet>
      <Dialog
        open={confirmDelete}
        onOpenChange={setConfirmDelete}
        title={t("common.delete")}
        description={t("connectors.deleteConfirm")}
        footer={
          <>
            <Button variant="ghost" onClick={() => setConfirmDelete(false)}>
              {t("common.cancel")}
            </Button>
            <Button variant="danger" loading={del.isPending} onClick={() => del.mutate()}>
              {t("common.delete")}
            </Button>
          </>
        }
      />
    </div>
  );
}
