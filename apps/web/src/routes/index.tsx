import { createFileRoute, Link } from "@tanstack/react-router";
import { GitBranchPlus } from "lucide-react";
import { useTranslation } from "react-i18next";
import { dashboardOverview } from "@/features/dashboard/queries";
import {
  ActivityFeed,
  AgentHumanCard,
  AgreementHeatmap,
  DispositionPanel,
  KpiRow,
  Leaderboard,
  OutcomeMix,
  ParetoChart,
  RepositoryMatrix,
  VerdictFlow,
} from "@/features/dashboard/sections";
import { useCan } from "@/features/session/hooks";
import { Button, PageHeader } from "@/shared/ui";

export const Route = createFileRoute("/")({
  loader: ({ context }) => context.queryClient.ensureQueryData(dashboardOverview),
  component: Dashboard,
});

function Dashboard() {
  const { t } = useTranslation();
  const can = useCan();
  return (
    <div className="space-y-5">
      <PageHeader
        title={t("dashboard.title")}
        description={t("dashboard.subtitle")}
        actions={
          can.analyze ? (
            <Button asChild variant="primary">
              <Link to="/validation/new">
                <GitBranchPlus />
                {t("runs.new")}
              </Link>
            </Button>
          ) : null
        }
      />
      <KpiRow />
      <div className="grid gap-4 xl:grid-cols-3">
        <VerdictFlow />
        <OutcomeMix />
      </div>
      <div className="grid gap-4 xl:grid-cols-3">
        <Leaderboard />
        <ParetoChart />
      </div>
      <div className="grid gap-4 xl:grid-cols-3">
        <RepositoryMatrix />
        <div className="space-y-4">
          <DispositionPanel />
          <AgentHumanCard />
        </div>
      </div>
      <div className="grid gap-4 xl:grid-cols-3">
        <AgreementHeatmap />
        <ActivityFeed />
      </div>
    </div>
  );
}
