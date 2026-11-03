/**
 * The control-plane application: the analyst API (services/ingestion makeApp — queue, workspace,
 * decisions, single assessments, CI ingest; unchanged) composed with the control-plane modules and
 * the web app. `App` is the type the web client is generated from (Eden Treaty) — every route here
 * is end-to-end typed.
 */
import { Elysia } from "elysia";
import { swagger } from "@elysiajs/swagger";
import { makeApp } from "@agentic-security-review/ingestion";
import { planAssessment } from "@agentic-security-review/adjudicator/jobs";
import { makeSourceEvidenceProvider } from "@agentic-security-review/adjudicator/source-evidence";
import { fixtureSourceClient } from "@agentic-security-review/adjudicator/fixture";
import type { ControlPlaneConfig } from "./config.ts";
import type { Deps } from "./deps.ts";
import { makeEventBus, type EventBus } from "./events/bus.ts";
import { eventRoutes } from "./events/routes.ts";
import { DbSecretStore, type SecretStore } from "./secrets/store.ts";
import { authRoutes } from "./auth/routes.ts";
import { metaRoutes, VERSION } from "./meta/routes.ts";
import { connectorRoutes } from "./connectors/routes.ts";
import { hypothesisRoutes } from "./hypotheses/routes.ts";
import { strategyRoutes } from "./strategies/routes.ts";
import { playbookRoutes } from "./playbooks/routes.ts";
import { runRoutes } from "./runs/routes.ts";
import { dispositionRoutes } from "./disposition/routes.ts";
import { dashboardRoutes } from "./dashboard/routes.ts";
import { staticRoutes } from "./http/static.ts";

export function makeDeps(config: ControlPlaneConfig, o: { secrets?: SecretStore; bus?: EventBus } = {}): Deps {
  return {
    config,
    secrets: o.secrets ?? new DbSecretStore(config.secrets.key, config.secrets.oldKeys),
    bus: o.bus ?? makeEventBus(config.databaseUrl),
  };
}

export function makeControlPlane(deps: Deps) {
  const { config } = deps;
  const analyst = makeApp({
    auth: config.auth,
    sourceEvidence: makeSourceEvidenceProvider({ fixtureSource: fixtureSourceClient() }),
    analysis: config.mockExecution ? { provider: "mock", worker: config.workers.analysis > 0, plan: (cls) => planAssessment(cls) } : undefined,
    dashboardPath: "/legacy",
    swagger: false,
  });
  return new Elysia()
    .use(swagger({
      path: "/swagger",
      documentation: {
        info: { title: "Agentic Security Review — control plane", version: VERSION, description: "Connectors · Hypothesis Base · validation runs · strategy studio · disposition · dashboard. The analyst API (queue, workspace, decisions) is included." },
        tags: [{ name: "live" }, { name: "connectors" }],
      },
    }))
    .use(analyst)
    .use(authRoutes(deps))
    .use(metaRoutes(deps))
    .use(eventRoutes(config.auth, deps.bus))
    .use(connectorRoutes(deps))
    .use(hypothesisRoutes(deps))
    .use(strategyRoutes(deps))
    .use(playbookRoutes(deps))
    .use(runRoutes(deps))
    .use(dispositionRoutes(deps))
    .use(dashboardRoutes(deps))
    .use(staticRoutes(config.webDist));
}

export type App = ReturnType<typeof makeControlPlane>;
