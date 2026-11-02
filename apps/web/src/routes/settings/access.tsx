import { useQuery } from "@tanstack/react-query";
import { createFileRoute } from "@tanstack/react-router";
import { useTranslation } from "react-i18next";
import { useCan, useMeta } from "@/features/session/hooks";
import { SettingsNav } from "@/features/shell/settings-nav";
import { api, unwrap } from "@/shared/api/client";
import { qk } from "@/shared/api/keys";
import { fmtDate } from "@/shared/lib/format";
import { Badge, Card, CardContent, CardHeader, CardTitle, PageHeader, Skeleton } from "@/shared/ui";

export const Route = createFileRoute("/settings/access")({ component: Access });

function Access() {
  const { t } = useTranslation();
  const can = useCan();
  const m = useMeta();
  const audit = useQuery({ queryKey: qk.audit, enabled: can.admin, queryFn: () => unwrap(api.api.audit.get({ query: { limit: 200 } })) });
  return (
    <div className="space-y-5">
      <PageHeader title={t("settings.title")} />
      <SettingsNav />
      <Card>
        <CardHeader>
          <CardTitle>{t("settings.accessPage.you")}</CardTitle>
        </CardHeader>
        <CardContent>
          {!m.data ? (
            <Skeleton className="h-24" />
          ) : (
            <dl className="grid gap-x-6 gap-y-2 text-sm sm:grid-cols-[10rem_1fr]">
              <dt className="text-muted-foreground">Name</dt>
              <dd>
                {m.data.principal.name} <code className="text-xs text-muted-foreground">{m.data.principal.id}</code>
              </dd>
              <dt className="text-muted-foreground">{t("settings.accessPage.roles")}</dt>
              <dd className="flex flex-wrap gap-1">
                {m.data.principal.roles.map((r) => (
                  <Badge key={r} variant="primary">
                    {r}
                  </Badge>
                ))}
              </dd>
              <dt className="text-muted-foreground">{t("settings.accessPage.repos")}</dt>
              <dd className="flex flex-wrap gap-1">
                {m.data.principal.repos.map((r) => (
                  <code key={r} className="rounded bg-surface-2 px-1.5 text-xs">
                    {r}
                  </code>
                ))}
              </dd>
              <dt className="text-muted-foreground">{t("settings.accessPage.mode")}</dt>
              <dd>
                {m.data.authMode}
                {m.data.principal.via ? ` · ${m.data.principal.via}` : ""}
              </dd>
            </dl>
          )}
        </CardContent>
      </Card>
      {can.admin ? (
        <Card>
          <CardHeader>
            <CardTitle>{t("settings.accessPage.audit")}</CardTitle>
          </CardHeader>
          <CardContent className="overflow-x-auto">
            {audit.isLoading ? (
              <Skeleton className="h-48" />
            ) : (
              <table className="w-full min-w-[640px] text-sm">
                <thead className="text-left text-xs text-muted-foreground">
                  <tr>
                    <th className="py-2 font-medium">{t("settings.accessPage.when")}</th>
                    <th className="py-2 font-medium">{t("settings.accessPage.actor")}</th>
                    <th className="py-2 font-medium">{t("settings.accessPage.action")}</th>
                    <th className="py-2 font-medium">{t("settings.accessPage.target")}</th>
                  </tr>
                </thead>
                <tbody>
                  {(audit.data ?? []).map((a) => (
                    <tr key={a.id} className="border-t border-border/70">
                      <td className="py-2 text-xs text-muted-foreground tabular">{fmtDate(a.createdAt)}</td>
                      <td className="py-2 font-mono text-xs">{a.actor}</td>
                      <td className="py-2">
                        <Badge>{a.action}</Badge>
                      </td>
                      <td className="py-2 font-mono text-xs text-muted-foreground">
                        {a.targetType}
                        {a.targetId ? `:${a.targetId.slice(0, 12)}` : ""}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </CardContent>
        </Card>
      ) : null}
    </div>
  );
}
