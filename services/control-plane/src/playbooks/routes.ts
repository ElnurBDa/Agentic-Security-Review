/** /api/playbooks — routing policies (admin writes) + a routing preview over a scope. */
import { Elysia, t } from "elysia";
import { audit } from "../audit.ts";
import type { Deps } from "../deps.ts";
import { actorOf, deny, guard, scopeOf, withAuth, type SetStatus } from "../http/context.ts";
import { planRun, RunError } from "../runs/service.ts";
import { deletePlaybook, getPlaybook, listPlaybooks, PlaybookError, savePlaybook, setDefaultPlaybook } from "./service.ts";

const fail = (set: SetStatus, e: unknown) => {
  if (e instanceof PlaybookError || e instanceof RunError) return deny(set, e.status, e.message);
  throw e;
};

const Sev = t.Union([t.Literal("critical"), t.Literal("high"), t.Literal("medium"), t.Literal("low"), t.Literal("info")]);
const Cls = t.Union([t.Literal("sast"), t.Literal("sca"), t.Literal("secret"), t.Literal("iac"), t.Literal("dast"), t.Literal("container")]);
export const RuleBody = t.Object({
  id: t.String({ minLength: 1, maxLength: 40, pattern: "^[A-Za-z0-9_-]+$" }), label: t.Optional(t.String({ maxLength: 120 })),
  when: t.Object({
    classes: t.Optional(t.Array(Cls, { maxItems: 6 })), severities: t.Optional(t.Array(Sev, { maxItems: 5 })),
    categories: t.Optional(t.Array(t.String({ maxLength: 120 }), { maxItems: 30 })), tools: t.Optional(t.Array(t.String({ maxLength: 80 }), { maxItems: 30 })),
    repos: t.Optional(t.Array(t.String({ maxLength: 300 }), { maxItems: 50 })),
  }),
  strategy: t.String({ maxLength: 80 }), model: t.Optional(t.String({ maxLength: 80 })),
});
const PlaybookBody = t.Object({
  key: t.String({ minLength: 2, maxLength: 40, pattern: "^[a-z0-9-]+$" }), name: t.String({ minLength: 2, maxLength: 120 }),
  description: t.Optional(t.String({ maxLength: 1000 })), rules: t.Array(RuleBody, { maxItems: 30 }),
  fallback: t.Object({ strategy: t.String({ maxLength: 80 }), model: t.Optional(t.String({ maxLength: 80 })) }),
});

export function playbookRoutes(deps: Deps) {
  return new Elysia({ prefix: "/api/playbooks" }).use(withAuth(deps.config.auth))
    .get("/", async ({ principal, set }) => {
      const g = guard(principal, set, "viewer"); if (g) return g;
      return listPlaybooks();
    })
    .get("/:key", async ({ principal, set, params }) => {
      const g = guard(principal, set, "viewer"); if (g) return g;
      try { return await getPlaybook(params.key); } catch (e) { return fail(set, e); }
    })
    .post("/", async ({ principal, set, body }) => {
      const g = guard(principal, set, "admin"); if (g) return g;
      try { const p = await savePlaybook(body, actorOf(principal!)); await audit(actorOf(principal!), "playbook.create", "playbook", p.key); set.status = 201; return p; } catch (e) { return fail(set, e); }
    }, { body: PlaybookBody })
    .put("/:key", async ({ principal, set, params, body }) => {
      const g = guard(principal, set, "admin"); if (g) return g;
      try { const p = await savePlaybook({ ...body, key: params.key }, actorOf(principal!), params.key); await audit(actorOf(principal!), "playbook.update", "playbook", p.key); return p; } catch (e) { return fail(set, e); }
    }, { body: t.Omit(PlaybookBody, ["key"]) })
    .post("/:key/default", async ({ principal, set, params }) => {
      const g = guard(principal, set, "admin"); if (g) return g;
      try { await setDefaultPlaybook(params.key); await audit(actorOf(principal!), "playbook.default", "playbook", params.key); return { ok: true }; } catch (e) { return fail(set, e); }
    })
    .delete("/:key", async ({ principal, set, params }) => {
      const g = guard(principal, set, "admin"); if (g) return g;
      try { await deletePlaybook(params.key); await audit(actorOf(principal!), "playbook.delete", "playbook", params.key); return { ok: true }; } catch (e) { return fail(set, e); }
    })
    // where would each finding of a scope go? (no write)
    .post("/:key/preview", async ({ principal, set, params, body }) => {
      const g = guard(principal, set, "viewer"); if (g) return g;
      try {
        const { plan } = await planRun({ mode: "production", scope: { findingIds: body.findingIds, includeDecided: true }, route: { playbookKey: params.key } }, await scopeOf(principal!), deps.config);
        return plan;
      } catch (e) { return fail(set, e); }
    }, { body: t.Object({ findingIds: t.Array(t.String({ format: "uuid" }), { minItems: 1, maxItems: 5000 }) }) });
}
