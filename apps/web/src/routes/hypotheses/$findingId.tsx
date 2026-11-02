import { useQuery } from "@tanstack/react-query";
import { createFileRoute, Link } from "@tanstack/react-router";
import { ChevronLeft, Download, GitBranchPlus } from "lucide-react";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { ClassBadge, OutcomeBadge, SeverityBadge, ToolChip } from "@/entities";
import { ActivityPanel, AssessmentsPanel, DecisionPanel, EvidencePanel, OverviewPanel, RawPanel } from "@/features/finding/panels";
import { workspaceQuery } from "@/features/finding/queries";
import { useCan } from "@/features/session/hooks";
import { ValidateDialog } from "@/features/validation/validate-dialog";
import { Badge, Button, ErrorState, Skeleton, Tabs, TabsContent, TabsList, TabsTrigger } from "@/shared/ui";

const TABS = ["overview", "evidence", "assessments", "decision", "activity", "raw"] as const;
type Tab = (typeof TABS)[number];

export const Route = createFileRoute("/hypotheses/$findingId")({
  validateSearch: (s: Record<string, unknown>): { tab?: Tab } => ({ tab: TABS.find((t) => t === s.tab) }),
  loader: ({ context, params }) => context.queryClient.ensureQueryData(workspaceQuery(params.findingId)).catch(() => null),
  component: FindingPage,
});

function FindingPage() {
  const { t } = useTranslation();
  const { findingId } = Route.useParams();
  const { tab = "overview" } = Route.useSearch();
  const navigate = Route.useNavigate();
  const can = useCan();
  const [validating, setValidating] = useState(false);
  const q = useQuery(workspaceQuery(findingId));
  if (q.isLoading)
    return (
      <div className="space-y-3">
        <Skeleton className="h-6 w-40" />
        <Skeleton className="h-9 w-2/3" />
        <Skeleton className="mt-6 h-72" />
      </div>
    );
  if (q.isError || !q.data) return <ErrorState error={q.error ?? new Error("not found")} onRetry={() => q.refetch()} />;
  const w = q.data;
  const ai = w.aiAssessments.find((a) => !a.superseded) ?? w.aiAssessments[0];
  return (
    <div className="space-y-5">
      <Link to="/hypotheses" className="inline-flex items-center gap-1 text-sm text-muted-foreground hover:text-foreground">
        <ChevronLeft className="size-4" />
        {t("nav.hypotheses")}
      </Link>
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="min-w-0 space-y-2">
          <div className="flex flex-wrap items-center gap-2">
            <SeverityBadge severity={w.finding.severity} />
            <ClassBadge cls={w.finding.findingClass} />
            {w.finding.cwe ? <span className="font-mono text-xs text-muted-foreground">{w.finding.cwe}</span> : null}
            {w.repository.fixture ? <Badge variant="outline">{t("hb.fixture")}</Badge> : null}
          </div>
          <h1 className="text-[22px] font-semibold leading-tight tracking-[-0.02em] sm:text-2xl">{w.finding.title}</h1>
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-sm text-muted-foreground">
            <span className="font-mono text-[13px]">{w.repository.path}</span>
            <span className="font-mono text-[13px]">
              {w.finding.primaryLocation?.file}
              {w.finding.primaryLocation?.line ? `:${w.finding.primaryLocation.line}` : ""}
            </span>
            <span className="flex gap-1">
              {[...new Set(w.scannerFindings.map((s) => s.tool).filter(Boolean))].map((x) => (
                <ToolChip key={x} tool={x!} />
              ))}
            </span>
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {w.decision ? (
            <OutcomeBadge outcome={w.decision.outcome} by="human" />
          ) : ai ? (
            <OutcomeBadge outcome={ai.outcome} confidence={ai.confidence} by="ai" />
          ) : null}
          <Button asChild variant="outline">
            <a href={`/api/findings/${findingId}/handoff`}>
              <Download />
              {t("finding.handoff")}
            </a>
          </Button>
          {can.analyze ? (
            <Button variant="primary" onClick={() => setValidating(true)}>
              <GitBranchPlus />
              {t("finding.validate")}
            </Button>
          ) : null}
        </div>
      </div>
      <Tabs value={tab} onValueChange={(v) => navigate({ search: { tab: v as Tab }, replace: true })}>
        <TabsList>
          {TABS.map((k) => (
            <TabsTrigger key={k} value={k}>
              {t(`finding.tabs.${k}`)}
              {k === "assessments" && w.aiAssessments.length ? (
                <span className="tabular text-xs text-subtle-foreground">{w.aiAssessments.length}</span>
              ) : null}
            </TabsTrigger>
          ))}
        </TabsList>
        <TabsContent value="overview">
          <OverviewPanel w={w} />
        </TabsContent>
        <TabsContent value="evidence">
          <EvidencePanel w={w} />
        </TabsContent>
        <TabsContent value="assessments">
          <AssessmentsPanel w={w} />
        </TabsContent>
        <TabsContent value="decision">
          <DecisionPanel w={w} />
        </TabsContent>
        <TabsContent value="activity">
          <ActivityPanel findingId={findingId} />
        </TabsContent>
        <TabsContent value="raw">
          <RawPanel w={w} />
        </TabsContent>
      </Tabs>
      <ValidateDialog open={validating} onOpenChange={setValidating} findingIds={[findingId]} title={w.finding.title} />
    </div>
  );
}
