import { useQuery } from "@tanstack/react-query";
import { createFileRoute, Link } from "@tanstack/react-router";
import { Plug, Plus } from "lucide-react";
import { useTranslation } from "react-i18next";
import { CATEGORY_ICON, ConnectorCard, DefinitionCard } from "@/features/connectors/cards";
import { catalogQuery, connectorsQuery } from "@/features/connectors/queries";
import { useCan } from "@/features/session/hooks";
import { Button, Callout, EmptyState, ErrorState, PageHeader, SectionTitle, Skeleton } from "@/shared/ui";

export const Route = createFileRoute("/connectors/")({ component: Connectors });

const CATEGORIES = ["commercial", "open-source", "agentic", "source"] as const;

function Connectors() {
  const { t } = useTranslation();
  const can = useCan();
  const list = useQuery(connectorsQuery);
  const cat = useQuery(catalogQuery);
  return (
    <div className="space-y-7">
      <PageHeader
        title={t("connectors.title")}
        description={t("connectors.subtitle")}
        actions={
          can.admin ? (
            <Button asChild variant="primary">
              <Link to="/connectors/new">
                <Plus />
                {t("connectors.add")}
              </Link>
            </Button>
          ) : null
        }
      />
      {cat.data && !cat.data.secretsAvailable ? <Callout tone="warning">{t("connectors.secretsDisabled")}</Callout> : null}
      <section>
        <SectionTitle>{t("connectors.configured")}</SectionTitle>
        {list.isError ? (
          <ErrorState error={list.error} onRetry={() => list.refetch()} />
        ) : list.isLoading ? (
          <Skeleton className="h-40" />
        ) : !list.data?.length ? (
          <EmptyState icon={Plug} title={t("connectors.none.title")} body={t("connectors.none.body")} />
        ) : (
          <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-4">
            {list.data.map((c) => (
              <ConnectorCard key={c.id} c={c as never} />
            ))}
          </div>
        )}
      </section>
      <section className="space-y-5">
        <SectionTitle>{t("connectors.catalog")}</SectionTitle>
        {CATEGORIES.map((k) => {
          const defs = (cat.data?.definitions ?? []).filter((d) => d.category === k);
          if (!defs.length) return null;
          const Icon = CATEGORY_ICON[k];
          return (
            <div key={k}>
              <h3 className="mb-2 flex items-center gap-2 text-sm font-medium">
                <Icon className="size-4 text-muted-foreground" />
                {t(`connectors.category.${k}`)}
              </h3>
              <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-4">
                {defs.map((d) => (
                  <DefinitionCard key={d.key} d={d} />
                ))}
              </div>
            </div>
          );
        })}
      </section>
    </div>
  );
}
