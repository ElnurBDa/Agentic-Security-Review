/** /api/meta (capabilities the UI adapts to), /api/settings (admin), /api/audit (admin). */
import { Elysia, t } from "elysia";
import { hasRole } from "@agentic-security-review/ingestion/auth";
import { paidExecutionState } from "@agentic-security-review/adjudicator/jobs";
import { listAudit } from "../audit.ts";
import type { Deps } from "../deps.ts";
import { fullCatalog } from "../models.ts";
import { actorOf, guard, withAuth } from "../http/context.ts";
import { getSettings, setSetting } from "../settings/service.ts";
import { createModel, createProvider, deleteModel, deleteProvider, listModels, listProviders, RegistryError, updateProvider } from "../settings/registry.ts";
import { audit } from "../audit.ts";
import { db } from "@agentic-security-review/ingestion/db";
import { sql } from "drizzle-orm";

export const VERSION = "0.1.0";

function registryFail(set: { status?: number | string }, e: unknown) {
  if (e instanceof RegistryError) { set.status = e.status; return { error: e.message }; }
  throw e;
}

export function metaRoutes(deps: Deps) {
  const { config } = deps;
  return new Elysia({ prefix: "/api" }).use(withAuth(config.auth))
    .get("/meta", async ({ principal, set }) => {
      const g = guard(principal, set, "viewer"); if (g) return g;
      const p = principal!;
      const [demo] = (await db.execute<{ n: number }>(sql`select count(*)::int as n from repository where metadata->>'fixture' = 'true'`) as unknown as { rows?: { n: number }[] }).rows ?? [];
      const s = await getSettings();
      return {
        version: VERSION, authMode: config.auth.mode,
        principal: { id: p.id, name: p.name, email: p.email ?? null, roles: p.roles, repos: p.repos, via: p.via ?? null, canAnalyze: hasRole(p, "analyst"), canAdmin: hasRole(p, "admin") },
        capabilities: {
          analysisWorkers: config.workers.analysis, mockExecution: config.mockExecution, paidProviders: config.paid.enabled,
          paidState: paidExecutionState(), secrets: deps.secrets.available, liveWriteBackReleased: !s.killSwitch,
          tokenLogin: config.auth.mode !== "dev" && !!(config.auth as { sessionSecret?: string }).sessionSecret, oidc: config.auth.mode === "oidc",
        },
        models: await fullCatalog(config), defaultModel: s.defaultModel, demoData: Number(demo?.n ?? 0) > 0, publicUrl: config.publicUrl,
      };
    })
    .get("/settings", async ({ principal, set }) => {
      const g = guard(principal, set, "viewer"); if (g) return g;
      return getSettings();
    })
    .patch("/settings", async ({ principal, set, body }) => {
      const g = guard(principal, set, "admin"); if (g) return g;
      if (body.defaultModel) await setSetting("defaultModel", body.defaultModel, actorOf(principal!));
      if (body.promotion) await setSetting("promotion", { ...(await getSettings()).promotion, ...body.promotion }, actorOf(principal!));
      return getSettings();
    }, { body: t.Object({ defaultModel: t.Optional(t.String({ maxLength: 80 })), promotion: t.Optional(t.Partial(t.Object({ minFpAgreePct: t.Number({ minimum: 0, maximum: 100 }), maxFalseAlarmPct: t.Number({ minimum: 0, maximum: 100 }), minScored: t.Integer({ minimum: 1 }), sampleSize: t.Integer({ minimum: 5, maximum: 500 }) }))) }) })
    // --- model registry: provider connections + the models that run on them (admin) ---
    .get("/settings/providers", async ({ principal, set }) => {
      const g = guard(principal, set, "admin"); if (g) return g;
      return listProviders();
    })
    .post("/settings/providers", async ({ principal, set, body }) => {
      const g = guard(principal, set, "admin"); if (g) return g;
      try {
        const p = await createProvider(config.secrets.key, body, actorOf(principal!));
        await audit(actorOf(principal!), "provider.create", "provider", p.id, { category: p.category });
        set.status = 201; return p;
      } catch (e) { return registryFail(set, e); }
    }, { body: t.Object({ category: t.String({ maxLength: 20 }), label: t.String({ minLength: 1, maxLength: 80 }), baseUrl: t.Optional(t.Union([t.String({ maxLength: 300 }), t.Null()])), codeEgress: t.Optional(t.Boolean()), apiKey: t.Optional(t.String({ maxLength: 400 })) }) })
    .put("/settings/providers/:id", async ({ principal, set, params, body }) => {
      const g = guard(principal, set, "admin"); if (g) return g;
      try {
        const p = await updateProvider(config.secrets.key, params.id, body, actorOf(principal!));
        await audit(actorOf(principal!), "provider.update", "provider", params.id);
        return p;
      } catch (e) { return registryFail(set, e); }
    }, { body: t.Object({ label: t.Optional(t.String({ maxLength: 80 })), baseUrl: t.Optional(t.Union([t.String({ maxLength: 300 }), t.Null()])), codeEgress: t.Optional(t.Boolean()), apiKey: t.Optional(t.String({ maxLength: 400 })) }) })
    .delete("/settings/providers/:id", async ({ principal, set, params }) => {
      const g = guard(principal, set, "admin"); if (g) return g;
      try {
        await deleteProvider(params.id, actorOf(principal!));
        await audit(actorOf(principal!), "provider.delete", "provider", params.id);
        return { ok: true };
      } catch (e) { return registryFail(set, e); }
    })
    .get("/settings/models", async ({ principal, set }) => {
      const g = guard(principal, set, "admin"); if (g) return g;
      return listModels();
    })
    .post("/settings/models", async ({ principal, set, body }) => {
      const g = guard(principal, set, "admin"); if (g) return g;
      try {
        const m = await createModel(body, actorOf(principal!));
        await audit(actorOf(principal!), "model.create", "model", m.id, { provider: m.providerId });
        set.status = 201; return m;
      } catch (e) { return registryFail(set, e); }
    }, { body: t.Object({ providerId: t.String({ maxLength: 60 }), modelName: t.String({ minLength: 1, maxLength: 120 }), label: t.Optional(t.String({ maxLength: 80 })), temperature: t.Optional(t.Union([t.Number({ minimum: 0, maximum: 2 }), t.Null()])) }) })
    .delete("/settings/models/:id", async ({ principal, set, params }) => {
      const g = guard(principal, set, "admin"); if (g) return g;
      try {
        await deleteModel(params.id, actorOf(principal!));
        await audit(actorOf(principal!), "model.delete", "model", params.id);
        return { ok: true };
      } catch (e) { return registryFail(set, e); }
    })
    .get("/audit", async ({ principal, set, query }) => {
      const g = guard(principal, set, "admin"); if (g) return g;
      return listAudit(query.limit ?? 100);
    }, { query: t.Object({ limit: t.Optional(t.Numeric({ minimum: 1, maximum: 500 })) }) });
}
