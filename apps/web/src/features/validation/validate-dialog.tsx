/** Validate one hypothesis (or a small set) now: pick a playbook or a strategy → a production run. */
import { useMutation, useQuery } from "@tanstack/react-query";
import { useNavigate } from "@tanstack/react-router";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";
import { api, errorMessage, unwrap } from "@/shared/api/client";
import { qk } from "@/shared/api/keys";
import { Button, Dialog, Label, Segmented, Select } from "@/shared/ui";

export function ValidateDialog({
  open,
  onOpenChange,
  findingIds,
  title,
}: {
  open: boolean;
  onOpenChange(o: boolean): void;
  findingIds: string[];
  title?: string;
}) {
  const { t } = useTranslation();
  const navigate = useNavigate();
  const [mode, setMode] = useState<"playbook" | "strategy">("playbook");
  const [playbook, setPlaybook] = useState<string>();
  const [strategy, setStrategy] = useState("now-blind-neutral");
  const pbs = useQuery({ queryKey: qk.playbooks.all, queryFn: () => unwrap(api.api.playbooks.get()), enabled: open });
  const strats = useQuery({ queryKey: qk.strategies.all, queryFn: () => unwrap(api.api.strategies.get()), enabled: open });
  const run = useMutation({
    mutationFn: () =>
      unwrap(
        api.api.runs.post({
          mode: "production",
          scope: { findingIds, includeDecided: true },
          route: mode === "playbook" ? { playbookKey: playbook } : { strategy },
          name: title ? `Validate · ${title.slice(0, 80)}` : undefined,
        }),
      ),
    onSuccess: (r) => {
      onOpenChange(false);
      toast.success(t("wizard.review.launch"));
      void navigate({ to: "/validation/runs/$runId", params: { runId: r.run.id } });
    },
    onError: (e) => toast.error(errorMessage(e)),
  });
  const options = [
    ...(strats.data?.builtins ?? []).map((s) => ({ value: s.key, label: s.key, hint: s.name })),
    ...(strats.data?.composed ?? []).filter((c) => c.status === "production").map((c) => ({ value: c.key, label: c.key, hint: c.name })),
  ];
  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      title={t("finding.validate")}
      description={title}
      footer={
        <>
          <Button variant="ghost" onClick={() => onOpenChange(false)}>
            {t("common.cancel")}
          </Button>
          <Button variant="primary" loading={run.isPending} onClick={() => run.mutate()}>
            {t("wizard.review.launch")}
          </Button>
        </>
      }
    >
      <div className="space-y-3">
        <Segmented<typeof mode>
          value={mode}
          onValueChange={setMode}
          options={[
            { value: "playbook", label: t("wizard.route.playbook") },
            { value: "strategy", label: t("wizard.route.strategy") },
          ]}
        />
        {mode === "playbook" ? (
          <div className="space-y-1.5">
            <Label>{t("wizard.route.playbook")}</Label>
            <Select
              value={playbook ?? pbs.data?.find((p) => p.isDefault)?.key}
              onValueChange={setPlaybook}
              options={(pbs.data ?? []).map((p) => ({
                value: p.key,
                label: p.name,
                hint: p.isDefault ? t("playbooks.default") : undefined,
              }))}
            />
          </div>
        ) : (
          <div className="space-y-1.5">
            <Label>{t("wizard.route.strategy")}</Label>
            <Select value={strategy} onValueChange={setStrategy} options={options} />
          </div>
        )}
      </div>
    </Dialog>
  );
}
