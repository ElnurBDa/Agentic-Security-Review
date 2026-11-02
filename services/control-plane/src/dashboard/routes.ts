/** /api/dashboard — live, scoped aggregates for the dashboard page. */
import { Elysia, t } from "elysia";
import type { Deps } from "../deps.ts";
import { guard, scopeOf, withAuth } from "../http/context.ts";
import { activity, agentHumanAgreement, benchmarks, dispositionFunnel, liveStrategies, overview, repositoryMatrix, timeseries } from "./queries.ts";

export function dashboardRoutes(deps: Deps) {
  return new Elysia({ prefix: "/api/dashboard" }).use(withAuth(deps.config.auth))
    .get("/overview", async ({ principal, set }) => { const g = guard(principal, set, "viewer"); if (g) return g; return overview(await scopeOf(principal!)); })
    .get("/timeseries", async ({ principal, set, query }) => { const g = guard(principal, set, "viewer"); if (g) return g; return timeseries(await scopeOf(principal!), query.days ?? 30); },
      { query: t.Object({ days: t.Optional(t.Numeric({ minimum: 7, maximum: 180 })) }) })
    .get("/benchmarks", async ({ principal, set }) => { const g = guard(principal, set, "viewer"); if (g) return g; return benchmarks(); })
    .get("/disposition", async ({ principal, set }) => { const g = guard(principal, set, "viewer"); if (g) return g; return dispositionFunnel(await scopeOf(principal!)); })
    .get("/repositories", async ({ principal, set }) => { const g = guard(principal, set, "viewer"); if (g) return g; return repositoryMatrix(await scopeOf(principal!)); })
    .get("/strategies", async ({ principal, set, query }) => { const g = guard(principal, set, "viewer"); if (g) return g; return liveStrategies(await scopeOf(principal!), query.days ?? 30); },
      { query: t.Object({ days: t.Optional(t.Numeric({ minimum: 1, maximum: 180 })) }) })
    .get("/agreement", async ({ principal, set }) => { const g = guard(principal, set, "viewer"); if (g) return g; return agentHumanAgreement(await scopeOf(principal!)); })
    .get("/activity", async ({ principal, set, query }) => { const g = guard(principal, set, "viewer"); if (g) return g; return activity(await scopeOf(principal!), query.limit ?? 40); },
      { query: t.Object({ limit: t.Optional(t.Numeric({ minimum: 5, maximum: 200 })) }) });
}
