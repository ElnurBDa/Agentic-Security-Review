/** /api/strategies — catalog, Strategy Studio (validate, drafts, duplicate), benchmark gate, promotion. */
import { Elysia, t } from "elysia";
import { validateGraph, NODE_KINDS_CATALOG, PALETTE } from "@agentic-security-review/strategy-graph";
import { audit } from "../audit.ts";
import type { Deps } from "../deps.ts";
import { actorOf, deny, guard, scopeOf, withAuth, type SetStatus } from "../http/context.ts";
import { createRun, RunError } from "../runs/service.ts";
import { getSettings } from "../settings/service.ts";
import {
  archive, catalog, createComposed, duplicateComposed, markBenchmarking, promote, strategyDetail, StrategyError, syncComposed, updateComposed,
} from "./service.ts";

const fail = (set: SetStatus, e: unknown) => {
  if (e instanceof StrategyError) return deny(set, e.status, e.message, e.detail);
  if (e instanceof RunError) return deny(set, e.status, e.message);
  throw e;
};
const Graph = t.Object({ schemaVersion: t.Literal(1), nodes: t.Array(t.Any(), { maxItems: 40 }), edges: t.Array(t.Any(), { maxItems: 60 }) });

/** The node palette without functions (the web app renders the inspector from it). */
const palette = () => PALETTE.map((k) => {
  const d = NODE_KINDS_CATALOG[k];
  return { kind: d.kind, label: d.label, description: d.description, category: d.category, ports: d.ports, params: d.params, decides: d.decides, speaks: d.speaks };
});

export function strategyRoutes(deps: Deps) {
  return new Elysia({ prefix: "/api/strategies" }).use(withAuth(deps.config.auth))
    .get("/", async ({ principal, set }) => {
      const g = guard(principal, set, "viewer"); if (g) return g;
      return { ...(await catalog()), palette: palette() };
    })
    .post("/validate", ({ principal, set, body }) => {
      const g = guard(principal, set, "viewer"); if (g) return g;
      return validateGraph(body.graph);
    }, { body: t.Object({ graph: t.Unknown() }) })
    .get("/:key", async ({ principal, set, params }) => {
      const g = guard(principal, set, "viewer"); if (g) return g;
      try { return await strategyDetail(decodeURIComponent(params.key)); } catch (e) { return fail(set, e); }
    })
    .post("/", async ({ principal, set, body }) => {
      const g = guard(principal, set, "analyst"); if (g) return g;
      try {
        const d = await createComposed(body, actorOf(principal!));
        await audit(actorOf(principal!), "strategy.create", "strategy", d.key);
        await syncComposed();
        set.status = 201; return d;
      } catch (e) { return fail(set, e); }
    }, { body: t.Object({ name: t.String({ minLength: 2, maxLength: 80 }), description: t.Optional(t.String({ maxLength: 2000 })), graph: Graph, basedOn: t.Optional(t.String({ maxLength: 80 })) }) })
    .put("/:key", async ({ principal, set, params, body }) => {
      const g = guard(principal, set, "analyst"); if (g) return g;
      try { const d = await updateComposed(decodeURIComponent(params.key), body, actorOf(principal!)); await syncComposed(); return d; } catch (e) { return fail(set, e); }
    }, { body: t.Object({ name: t.Optional(t.String({ minLength: 2, maxLength: 80 })), description: t.Optional(t.String({ maxLength: 2000 })), graph: t.Optional(Graph) }) })
    .post("/:key/duplicate", async ({ principal, set, params, body }) => {
      const g = guard(principal, set, "analyst"); if (g) return g;
      try { const d = await duplicateComposed(decodeURIComponent(params.key), actorOf(principal!), body?.name); await syncComposed(); set.status = 201; return d; } catch (e) { return fail(set, e); }
    }, { body: t.Optional(t.Object({ name: t.Optional(t.String({ minLength: 2, maxLength: 80 })) })) })
    .post("/:key/benchmark", async ({ principal, set, params, body }) => {
      const g = guard(principal, set, "analyst"); if (g) return g;
      const key = decodeURIComponent(params.key);
      try {
        await syncComposed();
        const settings = await getSettings();
        const r = await createRun({
          name: `Benchmark · ${key}`, mode: "benchmark", scope: { benchmarkSize: body?.sampleSize ?? settings.promotion.sampleSize },
          route: { strategy: key, model: body?.model },
        }, await scopeOf(principal!), deps.config, actorOf(principal!));
        await markBenchmarking(key, r.run.id);
        await audit(actorOf(principal!), "strategy.benchmark", "strategy", key, { runId: r.run.id });
        set.status = 202; return { run: r.run, plan: r.plan, enqueued: r.enqueued };
      } catch (e) { return fail(set, e); }
    }, { body: t.Optional(t.Object({ sampleSize: t.Optional(t.Integer({ minimum: 5, maximum: 500 })), model: t.Optional(t.String()) })) })
    .post("/:key/promote", async ({ principal, set, params }) => {
      const g = guard(principal, set, "admin"); if (g) return g;
      try {
        const d = await promote(decodeURIComponent(params.key), actorOf(principal!));
        await audit(actorOf(principal!), "strategy.promote", "strategy", d.key, { version: d.version, benchmark: d.benchmark });
        await syncComposed(); return d;
      } catch (e) { return fail(set, e); }
    })
    .post("/:key/archive", async ({ principal, set, params }) => {
      const g = guard(principal, set, "admin"); if (g) return g;
      try { const d = await archive(decodeURIComponent(params.key)); await audit(actorOf(principal!), "strategy.archive", "strategy", d.key); await syncComposed(); return d; } catch (e) { return fail(set, e); }
    });
}
