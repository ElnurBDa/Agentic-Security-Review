import { Link } from "@tanstack/react-router";
import { Bot, Building2, Code2, GitMerge } from "lucide-react";
import { useTranslation } from "react-i18next";
import { Monogram, StatusDot } from "@/entities";
import { describeCron, fmtNumber, fmtRelative, monogramOf } from "@/shared/lib/format";
import { Badge, Card } from "@/shared/ui";
import type { CatalogEntry } from "./queries";

export const CATEGORY_ICON = { commercial: Building2, "open-source": Code2, agentic: Bot, source: GitMerge } as const;

export function DefinitionCard({ d }: { d: CatalogEntry }) {
  const { t } = useTranslation();
  const planned = d.status === "planned";
  const body = (
    <Card className={planned ? "h-full p-4 opacity-80" : "h-full p-4 transition-colors hover:border-primary/40"}>
      <div className="flex items-start gap-3">
        <Monogram text={d.monogram} className={planned ? "from-surface-3 to-surface-3 text-muted-foreground" : undefined} />
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="font-medium">{d.name}</span>
            {d.status !== "available" ? (
              <Badge variant={planned ? "outline" : "info"}>{t(`connectors.${d.status as "planned"}`)}</Badge>
            ) : null}
          </div>
          <div className="text-xs text-muted-foreground">
            {d.vendor} · {d.mode}
            {d.classes.length ? ` · ${d.classes.join(", ").toUpperCase()}` : ""}
          </div>
        </div>
      </div>
      <p className="mt-3 line-clamp-3 text-[13px] text-muted-foreground">{d.description}</p>
      {planned && d.todayVia ? (
        <p className="mt-2 text-xs text-link">
          {t("connectors.todayVia")}: {d.todayVia}
        </p>
      ) : null}
    </Card>
  );
  return planned ? (
    body
  ) : (
    <Link to="/connectors/new" search={{ type: d.key }} className="block h-full rounded-xl focus-visible:outline-offset-4">
      {body}
    </Link>
  );
}

export function ConnectorCard({
  c,
}: {
  c: {
    id: string;
    name: string;
    status: string;
    lastSyncAt: string | Date | null;
    schedule: string | null;
    definition: CatalogEntry | null;
    contribution: { findings: number; open: number };
    enabled: boolean;
  };
}) {
  const { t } = useTranslation();
  return (
    <Link to="/connectors/$connectorId" params={{ connectorId: c.id }} className="block h-full rounded-xl focus-visible:outline-offset-4">
      <Card className="h-full p-4 transition-colors hover:border-border-strong">
        <div className="flex items-start gap-3">
          {/* one SARIF definition serves many tools — label those instances by their own name */}
          <Monogram text={c.definition?.key === "sarif" ? monogramOf(c.name) : (c.definition?.monogram ?? "?")} />
          <div className="min-w-0 flex-1">
            <div className="truncate font-medium" title={c.name}>
              {c.name}
            </div>
            <div className="flex min-w-0 items-center gap-1.5 text-xs text-muted-foreground">
              <StatusDot status={c.enabled ? c.status : "disabled"} pulse />
              <span className="shrink-0">{t(`connectors.status.${(c.enabled ? c.status : "disabled") as "healthy"}`)}</span>
              <span className="truncate text-subtle-foreground">· {c.definition?.name}</span>
            </div>
          </div>
        </div>
        <dl className="mt-4 grid grid-cols-3 gap-2 text-xs">
          <div>
            <dt className="text-subtle-foreground">Findings</dt>
            <dd className="tabular font-medium">{fmtNumber(c.contribution.findings)}</dd>
          </div>
          <div>
            <dt className="text-subtle-foreground">Open</dt>
            <dd className="tabular font-medium">{fmtNumber(c.contribution.open)}</dd>
          </div>
          <div>
            <dt className="text-subtle-foreground">Last sync</dt>
            <dd className="truncate">{c.lastSyncAt ? fmtRelative(c.lastSyncAt) : t("common.never")}</dd>
          </div>
        </dl>
        <div className="mt-2 text-[11px] text-subtle-foreground">
          {c.schedule ? <span title={c.schedule}>{describeCron(c.schedule)}</span> : t("connectors.manual")}
        </div>
      </Card>
    </Link>
  );
}
