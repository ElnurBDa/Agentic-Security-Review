import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { createFileRoute, Link, useNavigate } from "@tanstack/react-router";
import { CheckCircle2, ChevronLeft, PlugZap } from "lucide-react";
import { useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";
import { Monogram } from "@/entities";
import { DefinitionCard } from "@/features/connectors/cards";
import { catalogQuery } from "@/features/connectors/queries";
import { initialValues, SchemaForm, type Values } from "@/features/connectors/schema-form";
import { ApiError, api, errorMessage, unwrap } from "@/shared/api/client";
import {
  Button,
  Callout,
  Card,
  CardContent,
  CodeSnippet,
  FieldHint,
  Input,
  Label,
  PageHeader,
  SecretValue,
  Select,
  Skeleton,
} from "@/shared/ui";

export const Route = createFileRoute("/connectors/new")({
  validateSearch: (s: Record<string, unknown>): { type?: string } => ({ type: typeof s.type === "string" ? s.type : undefined }),
  component: NewConnector,
});

const SCHEDULES = [
  { value: "", label: "Manual only" },
  { value: "0 * * * *", label: "Hourly" },
  { value: "0 2 * * *", label: "Nightly (02:00 UTC)" },
  { value: "0 2 * * 1", label: "Weekly (Mon 02:00)" },
];

/** How to produce `report.sarif` for each scanner — shown next to the push snippet. */
const SCAN_CMD: Record<string, string> = {
  gitleaks: "gitleaks detect --report-format sarif --report-path report.sarif",
  trivy: "trivy fs --format sarif -o report.sarif .",
  semgrep: "semgrep scan --config auto --sarif -o report.sarif",
  codeql: "codeql database analyze <db> --format=sarif-latest --output=report.sarif",
  gosec: "gosec -fmt sarif -out report.sarif ./...",
  bandit: "bandit -r . -f sarif -o report.sarif",
  checkov: "checkov -d . -o sarif && mv results_sarif.sarif report.sarif",
  "eslint-security": "eslint . -f @microsoft/eslint-formatter-sarif -o report.sarif",
};

/** A copy-paste curl to push an artifact straight from a developer's machine (no CI). */
function localPushCmd(o: { token: string | null; id: string; artifact: string; contentType: string }): string {
  const origin = typeof window !== "undefined" ? window.location.origin : "http://127.0.0.1:3000";
  const auth = o.token ?? "$AGENTIC_SAST_TOKEN";
  return [
    `curl -sS --fail-with-body -X POST \\`,
    `  -H "Authorization: Bearer ${auth}" \\`,
    `  -H "Content-Type: ${o.contentType}" \\`,
    `  "${origin}/api/connectors/${o.id}/ingest?repo=<group/project>&commit=$(git rev-parse HEAD)&branch=$(git rev-parse --abbrev-ref HEAD)" \\`,
    `  --data-binary @${o.artifact}`,
  ].join("\n");
}

function NewConnector() {
  const { t } = useTranslation();
  const { type } = Route.useSearch();
  const navigate = useNavigate();
  const qc = useQueryClient();
  const cat = useQuery(catalogQuery);
  const def = cat.data?.definitions.find((d) => d.key === type);
  const fields = useMemo(() => def?.fields ?? [], [def]);
  const [name, setName] = useState("");
  const [values, setValues] = useState<Values>({});
  const [secrets, setSecrets] = useState<Record<string, string>>({});
  const [schedule, setSchedule] = useState("");
  const [grants, setGrants] = useState("*");
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [created, setCreated] = useState<{ id: string; token: string | null; snippet: string | null; tool?: string; artifact?: string; contentType?: string } | null>(null);
  const merged = { ...initialValues(fields), ...values };
  const create = useMutation({
    mutationFn: () =>
      unwrap(
        api.api.connectors.post({
          definitionKey: def!.key,
          name: name || def!.name,
          config: merged,
          secrets: Object.keys(secrets).length ? secrets : undefined,
          schedule: def!.capabilities.schedule && schedule ? schedule : null,
          repoGrants: def!.capabilities.push
            ? grants
                .split(",")
                .map((g) => g.trim())
                .filter(Boolean)
            : undefined,
        }),
      ),
    onSuccess: (r) => {
      void qc.invalidateQueries({ queryKey: ["connectors"] });
      setCreated({
        id: r.connector.id,
        token: r.ingestToken,
        snippet: r.ciSnippet,
        tool: String(merged.tool ?? ""),
        artifact: String(merged.artifact ?? "report.sarif") || "report.sarif",
        contentType: def!.key === "fortify-fpr" ? "application/octet-stream" : "application/sarif+json",
      });
      if (!r.ingestToken) toast.success(t("connectors.finish"));
    },
    onError: (e) => {
      const f = e instanceof ApiError ? (e.detail as { field?: string } | undefined)?.field : undefined;
      if (f) setErrors({ [f]: errorMessage(e) });
      toast.error(errorMessage(e));
    },
  });
  const test = useMutation({
    mutationFn: (id: string) => unwrap(api.api.connectors({ id }).test.post()),
    onSuccess: () => toast.success(t("connectors.test")),
  });

  if (!type || !def) {
    return (
      <div className="space-y-5">
        <Link to="/connectors" className="inline-flex items-center gap-1 text-sm text-muted-foreground hover:text-foreground">
          <ChevronLeft className="size-4" />
          {t("connectors.title")}
        </Link>
        <PageHeader title={t("connectors.choose")} />
        {cat.isLoading ? (
          <Skeleton className="h-64" />
        ) : (
          <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
            {(cat.data?.definitions ?? []).map((d) => (
              <DefinitionCard key={d.key} d={d} />
            ))}
          </div>
        )}
      </div>
    );
  }

  if (created) {
    return (
      <div className="mx-auto max-w-3xl space-y-5">
        <div className="flex items-center gap-3">
          <CheckCircle2 className="size-6 text-success" />
          <h1 className="text-xl font-semibold">{t("connectors.finish")}</h1>
        </div>
        {created.token ? (
          <Card>
            <CardContent className="space-y-3 pt-5">
              <div className="font-medium">{t("connectors.token")}</div>
              <SecretValue value={created.token} />
              <FieldHint>{t("connectors.tokenOnce")}</FieldHint>
            </CardContent>
          </Card>
        ) : null}
        {created.tool && SCAN_CMD[created.tool] ? (
          <Card>
            <CardContent className="space-y-2 pt-5">
              <div className="font-medium">{t("connectors.scanCommand")}</div>
              <FieldHint>{t("connectors.scanHelp")}</FieldHint>
              <CodeSnippet code={SCAN_CMD[created.tool]!} />
            </CardContent>
          </Card>
        ) : null}
        {created.snippet ? (
          <Card>
            <CardContent className="space-y-2 pt-5">
              <div className="font-medium">{t("connectors.snippet")}</div>
              <CodeSnippet code={created.snippet} />
            </CardContent>
          </Card>
        ) : null}
        {def.capabilities.push ? (
          <Card>
            <CardContent className="space-y-2 pt-5">
              <div className="font-medium">{t("connectors.localPush")}</div>
              <FieldHint>{t("connectors.localHelp")}</FieldHint>
              <CodeSnippet
                code={localPushCmd({ token: created.token, id: created.id, artifact: created.artifact ?? "report.sarif", contentType: created.contentType ?? "application/sarif+json" })}
              />
            </CardContent>
          </Card>
        ) : null}
        <div className="flex gap-2">
          {def.capabilities.test ? (
            <Button variant="outline" loading={test.isPending} onClick={() => test.mutate(created.id)}>
              <PlugZap />
              {t("connectors.test")}
            </Button>
          ) : null}
          <Button variant="primary" onClick={() => navigate({ to: "/connectors/$connectorId", params: { connectorId: created.id } })}>
            {t("common.open")}
          </Button>
        </div>
      </div>
    );
  }

  return (
    <div className="mx-auto max-w-3xl space-y-5">
      <Link to="/connectors/new" className="inline-flex items-center gap-1 text-sm text-muted-foreground hover:text-foreground">
        <ChevronLeft className="size-4" />
        {t("connectors.choose")}
      </Link>
      <div className="flex items-center gap-3">
        <Monogram text={def.monogram} />
        <div>
          <h1 className="text-xl font-semibold">{def.name}</h1>
          <p className="text-sm text-muted-foreground">
            {def.vendor} · {def.mode}
          </p>
        </div>
      </div>
      <p className="text-sm text-muted-foreground">{def.description}</p>
      {def.mode === "agentic" ? (
        <Callout tone="primary" title={t("connectors.contract")}>
          POST JSON matching <code>/api/connectors/contracts/hypotheses</code> — every hypothesis enters the Hypothesis Base and is
          validated like scanner output.
        </Callout>
      ) : null}
      <Card>
        <CardContent className="space-y-5 pt-5">
          <div className="space-y-1.5">
            <Label htmlFor="cname">{t("connectors.name")}</Label>
            <Input id="cname" value={name} onChange={(e) => setName(e.target.value)} placeholder={def.name} />
          </div>
          <SchemaForm
            fields={fields}
            values={merged}
            onChange={setValues}
            secrets={secrets}
            onSecret={(f, v) => setSecrets((s) => ({ ...s, [f]: v }))}
            errors={errors}
          />
          {def.capabilities.schedule ? (
            <div className="max-w-xs space-y-1.5">
              <Label>{t("connectors.schedule")}</Label>
              <Select
                value={schedule || "manual"}
                onValueChange={(v) => setSchedule(v === "manual" ? "" : v)}
                options={SCHEDULES.map((s) => ({ value: s.value || "manual", label: s.label }))}
              />
            </div>
          ) : null}
          {def.capabilities.push ? (
            <div className="space-y-1.5">
              <Label htmlFor="grants">{t("connectors.repoGrants")}</Label>
              <Input
                id="grants"
                value={grants}
                onChange={(e) => setGrants(e.target.value)}
                placeholder="group/sub/*, exact/path"
                className="font-mono text-[13px]"
              />
            </div>
          ) : null}
        </CardContent>
      </Card>
      <div className="flex justify-end gap-2">
        <Button asChild variant="ghost">
          <Link to="/connectors">{t("common.cancel")}</Link>
        </Button>
        <Button
          variant="primary"
          loading={create.isPending}
          onClick={() => {
            setErrors({});
            create.mutate();
          }}
        >
          {t("common.create")}
        </Button>
      </div>
    </div>
  );
}
