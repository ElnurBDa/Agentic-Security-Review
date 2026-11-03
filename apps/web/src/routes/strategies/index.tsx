import { emptyGraph, templateOf } from "@agentic-security-review/strategy-graph";
import { useMutation, useQuery } from "@tanstack/react-query";
import { createFileRoute, Link, useNavigate } from "@tanstack/react-router";
import { BadgeCheck, Brain, Plus } from "lucide-react";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";
import { RoleAvatar } from "@/entities";
import { useCan } from "@/features/session/hooks";
import { strategiesQuery } from "@/features/validation/queries";
import { api, errorMessage, unwrap } from "@/shared/api/client";
import { fmtCompact, fmtDuration, fmtPct } from "@/shared/lib/format";
import {
  Badge,
  Button,
  Card,
  Dialog,
  EmptyState,
  ErrorState,
  Input,
  Label,
  PageHeader,
  SectionTitle,
  Select,
  Skeleton,
  Tip,
} from "@/shared/ui";

export const Route = createFileRoute("/strategies/")({ component: Catalog });

const BADGE: Record<string, "neutral" | "primary" | "info" | "success" | "warning"> = {
  base: "neutral",
  debate: "info",
  robust: "success",
  cost: "warning",
  core: "primary",
  custom: "primary",
};

function Catalog() {
  const { t } = useTranslation();
  const can = useCan();
  const navigate = useNavigate();
  const q = useQuery(strategiesQuery);
  const [open, setOpen] = useState(false);
  const [name, setName] = useState("");
  const [from, setFrom] = useState("c1-tiered");
  const create = useMutation({
    mutationFn: () =>
      unwrap(
        api.api.strategies.post({
          name,
          graph: (from === "empty" ? emptyGraph() : templateOf(from)!) as never,
          basedOn: from === "empty" ? undefined : from,
        }),
      ),
    onSuccess: (d) => {
      toast.success(t("studio.created"));
      setOpen(false);
      void navigate({ to: "/strategies/$key", params: { key: d.key } });
    },
    onError: (e) => toast.error(errorMessage(e)),
  });
  if (q.isError) return <ErrorState error={q.error} onRetry={() => q.refetch()} />;
  return (
    <div className="space-y-6">
      <PageHeader
        title={t("studio.title")}
        description={t("studio.subtitle")}
        actions={
          can.analyze ? (
            <Button variant="primary" onClick={() => setOpen(true)}>
              <Plus />
              {t("studio.newStrategy")}
            </Button>
          ) : null
        }
      />
      <section>
        <SectionTitle>{t("studio.composed")}</SectionTitle>
        {q.isLoading ? (
          <Skeleton className="h-24" />
        ) : !q.data?.composed.length ? (
          <EmptyState icon={Brain} title={t("studio.newStrategy")} body={t("studio.subtitle")} />
        ) : (
          <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
            {q.data.composed.map((c) => {
              const b = c.benchmark as { passed?: boolean } | null;
              return (
                <Link key={c.key} to="/strategies/$key" params={{ key: c.key }} className="block rounded-xl focus-visible:outline-offset-4">
                  <Card className="h-full p-4 transition-colors hover:border-border-strong">
                    <div className="flex items-center gap-2">
                      <Brain className="size-4 text-primary" />
                      <span className="truncate font-medium">{c.name}</span>
                      <Badge variant={c.status === "production" ? "success" : "neutral"} className="ml-auto">
                        {t(`enum.strategyStatus.${c.status}`)}
                      </Badge>
                    </div>
                    <code className="mt-1 block text-xs text-muted-foreground">
                      {c.key} · v{c.version}
                    </code>
                    <div className="mt-3 flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
                      {c.estimate ? (
                        <span className="tabular">
                          {c.estimate.calls.min}–{c.estimate.calls.max} calls · ≈{fmtCompact(c.estimate.tokens.typical)} tok
                        </span>
                      ) : (
                        <span className="text-danger">invalid graph</span>
                      )}
                      {b ? (
                        <Badge variant={b.passed ? "success" : "warning"}>
                          {b.passed ? t("studio.gate.passed") : t("studio.gate.failed")}
                        </Badge>
                      ) : null}
                    </div>
                  </Card>
                </Link>
              );
            })}
          </div>
        )}
      </section>
      <section>
        <SectionTitle aside={<span className="text-xs text-muted-foreground">{t("studio.measured")}</span>}>
          {t("studio.builtins")}
        </SectionTitle>
        <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
          {(q.data?.builtins ?? []).map((s) => {
            return (
              <Link key={s.key} to="/strategies/$key" params={{ key: s.key }} className="block rounded-xl focus-visible:outline-offset-4">
                <Card className="flex h-full flex-col p-4 transition-colors hover:border-border-strong">
                  <div className="flex items-start gap-2">
                    <div className="min-w-0">
                      <code className="text-[13px] font-semibold">{s.key}</code>
                      <div className="truncate text-xs text-muted-foreground">{s.name}</div>
                    </div>
                    <div className="ml-auto flex items-center gap-1">
                      {s.exact ? (
                        <Tip content={t("studio.exactHelp")}>
                          <BadgeCheck className="size-4 text-success" />
                        </Tip>
                      ) : null}
                      <Badge variant={BADGE[s.badge] ?? "neutral"}>{s.badge}</Badge>
                    </div>
                  </div>
                  <p className="mt-2 line-clamp-3 flex-1 text-[13px] text-muted-foreground">{s.summary}</p>
                  <div className="mt-3 flex items-center gap-1">
                    {s.roles.map((r) => (
                      <RoleAvatar key={r} role={r} size="sm" />
                    ))}
                  </div>
                  {s.live && s.live.n > 0 ? (
                    <dl className="mt-3 grid grid-cols-4 gap-2 border-t border-border pt-3 text-xs">
                      <div>
                        <dt className="text-subtle-foreground">{t("studio.runs")}</dt>
                        <dd className="tabular font-medium">{s.live.n}</dd>
                      </div>
                      <div>
                        <dt className="text-subtle-foreground">{t("studio.inconclusive")}</dt>
                        <dd className="tabular font-medium">{fmtPct(s.live.incPct)}</dd>
                      </div>
                      <div>
                        <dt className="text-subtle-foreground">{t("studio.tokensLabel")}</dt>
                        <dd className="tabular font-medium">{fmtCompact(s.live.avgTokens ?? undefined)}</dd>
                      </div>
                      <div>
                        <dt className="text-subtle-foreground">{t("studio.timeLabel")}</dt>
                        <dd className="tabular font-medium">{fmtDuration(s.live.avgMs ?? undefined)}</dd>
                      </div>
                    </dl>
                  ) : (
                    <div className="mt-3 border-t border-border pt-3 text-xs text-subtle-foreground">{t("studio.noLive")}</div>
                  )}
                </Card>
              </Link>
            );
          })}
        </div>
      </section>
      <Dialog
        open={open}
        onOpenChange={setOpen}
        title={t("studio.newStrategy")}
        footer={
          <>
            <Button variant="ghost" onClick={() => setOpen(false)}>
              {t("common.cancel")}
            </Button>
            <Button variant="primary" loading={create.isPending} disabled={name.trim().length < 2} onClick={() => create.mutate()}>
              {t("common.create")}
            </Button>
          </>
        }
      >
        <div className="space-y-3">
          <div className="space-y-1.5">
            <Label htmlFor="sname">{t("studio.newName")}</Label>
            <Input id="sname" value={name} onChange={(e) => setName(e.target.value)} placeholder="Tiered → evidence-forced" autoFocus />
          </div>
          <div className="space-y-1.5">
            <Label>Start from</Label>
            <Select
              value={from}
              onValueChange={setFrom}
              options={[
                { value: "empty", label: "Empty (classify → verdict)" },
                ...(q.data?.builtins ?? []).map((b) => ({ value: b.key, label: t("studio.fromTemplate", { name: b.key }), hint: b.name })),
              ]}
            />
          </div>
        </div>
      </Dialog>
    </div>
  );
}
