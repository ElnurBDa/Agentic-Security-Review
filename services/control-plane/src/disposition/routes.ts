/** /api/disposition (policy, mode, kill switch, actions) and /api/review (the human-in-the-loop queue). */
import { Elysia, t } from "elysia";
import { hasRole } from "@agentic-security-review/ingestion/auth";
import { DecisionError } from "@agentic-security-review/ingestion/queries";
import { DISPOSITION_ACTIONS, DISPOSITION_STATES } from "@agentic-security-review/domain";
import { audit } from "../audit.ts";
import type { Deps } from "../deps.ts";
import { actorOf, deny, findingGuard, guard, isUuid, scopeOf, withAuth, type SetStatus } from "../http/context.ts";
import { getSettings, setSetting } from "../settings/service.ts";
import { RAILS } from "./policy.ts";
import {
  activePolicy, applyHumanDecision, approveAction, DispositionError, getAction, LIVE_CONFIRMATION, listActions, previewVerdict, rejectAction, savePolicy, setMode,
} from "./service.ts";

const fail = (set: SetStatus, e: unknown) => {
  if (e instanceof DispositionError || e instanceof DecisionError) return deny(set, e.status, e.message);
  throw e;
};
const Sev = t.Union([t.Literal("critical"), t.Literal("high"), t.Literal("medium"), t.Literal("low"), t.Literal("info")]);
const Rule = t.Object({
  id: t.String({ minLength: 1, maxLength: 40, pattern: "^[A-Za-z0-9_-]+$" }), label: t.Optional(t.String({ maxLength: 160 })),
  when: t.Object({
    outcomes: t.Optional(t.Array(t.Union([t.Literal("supported_tp"), t.Literal("hardening"), t.Literal("refuted_fp"), t.Literal("inconclusive")]))),
    minConfidence: t.Optional(t.Number({ minimum: 0, maximum: 1 })), severities: t.Optional(t.Array(Sev)),
    classes: t.Optional(t.Array(t.UnionEnum(["sast", "sca", "secret", "iac", "dast", "container"]))), sources: t.Optional(t.Array(t.Union([t.Literal("fortify-ssc"), t.Literal("sonatype-iq"), t.Literal("oss"), t.Literal("unknown")]))),
    strategies: t.Optional(t.Array(t.String({ maxLength: 80 }))),
  }),
  action: t.UnionEnum(DISPOSITION_ACTIONS),
});

export function dispositionRoutes(deps: Deps) {
  const { secrets } = deps;
  const policy = new Elysia({ prefix: "/api/disposition" }).use(withAuth(deps.config.auth))
    .get("/policy", async ({ principal, set }) => {
      const g = guard(principal, set, "viewer"); if (g) return g;
      const [p, s] = await Promise.all([activePolicy(), getSettings()]);
      return { policy: p, rails: RAILS, killSwitch: s.killSwitch, liveConfirmation: LIVE_CONFIRMATION, effectiveLive: p.mode === "live" && !s.killSwitch };
    })
    .put("/policy", async ({ principal, set, body }) => {
      const g = guard(principal, set, "admin"); if (g) return g;
      try { const p = await savePolicy(body, actorOf(principal!)); await audit(actorOf(principal!), "disposition.policy", "policy", p.id, { version: p.version }); return p; } catch (e) { return fail(set, e); }
    }, { body: t.Object({ name: t.String({ minLength: 2, maxLength: 120 }), description: t.Optional(t.String({ maxLength: 1000 })), rules: t.Array(Rule, { maxItems: 40 }), floor: Sev, minConfidence: t.Number({ minimum: 0, maximum: 1 }) }) })
    .post("/mode", async ({ principal, set, body }) => {
      const g = guard(principal, set, "admin"); if (g) return g;
      try { const p = await setMode(body.mode, body.confirm, actorOf(principal!)); await audit(actorOf(principal!), "disposition.mode", "policy", p.id, { mode: body.mode }); return p; } catch (e) { return fail(set, e); }
    }, { body: t.Object({ mode: t.Union([t.Literal("shadow"), t.Literal("live")]), confirm: t.Optional(t.String()) }) })
    .post("/kill-switch", async ({ principal, set, body }) => {
      const g = guard(principal, set, "admin"); if (g) return g;
      await setSetting("killSwitch", body.engaged, actorOf(principal!));
      await audit(actorOf(principal!), body.engaged ? "disposition.kill-switch.engage" : "disposition.kill-switch.release", "setting", "killSwitch");
      return { killSwitch: body.engaged };
    }, { body: t.Object({ engaged: t.Boolean() }) })
    .get("/actions", async ({ principal, set, query }) => {
      const g = guard(principal, set, "viewer"); if (g) return g;
      const states = query.states?.split(",").filter((s) => (DISPOSITION_STATES as readonly string[]).includes(s));
      return listActions(await scopeOf(principal!), { states, limit: query.limit, offset: query.offset });
    }, { query: t.Object({ states: t.Optional(t.String()), limit: t.Optional(t.Numeric({ minimum: 1, maximum: 500 })), offset: t.Optional(t.Numeric({ minimum: 0 })) }) })
    .get("/preview/:verdictId", async ({ principal, set, params }) => {
      const g = guard(principal, set, "viewer"); if (g) return g;
      if (!isUuid(params.verdictId)) return deny(set, 404, "not found");
      try { return await previewVerdict(params.verdictId, secrets); } catch (e) { return fail(set, e); }
    });

  const review = new Elysia({ prefix: "/api/review" }).use(withAuth(deps.config.auth))
    .get("/queue", async ({ principal, set, query }) => {
      const g = guard(principal, set, "viewer"); if (g) return g;
      const states = query.kind === "approval" ? ["awaiting_approval"] : query.kind === "human" ? ["queued_review"] : ["awaiting_approval", "queued_review"];
      return listActions(await scopeOf(principal!), { states, limit: query.limit ?? 200, excludeHumanDecided: true });
    }, { query: t.Object({ kind: t.Optional(t.Union([t.Literal("approval"), t.Literal("human"), t.Literal("all")])), limit: t.Optional(t.Numeric({ minimum: 1, maximum: 500 })) }) })
    .post("/findings/:findingId/decide", async ({ principal, set, params, body }) => {
      const g = guard(principal, set, "analyst"); if (g) return g;
      const fg = await findingGuard(principal!, params.findingId, set); if (fg) return fg;
      try {
        const res = await applyHumanDecision(
          {
            findingId: params.findingId, actorId: principal!.id, outcome: body.outcome,
            resolution: body.resolution ?? null, rationale: body.rationale, evidence: body.evidence,
            expectedCurrentId: body.expectedCurrentId,
          },
          { isAdmin: hasRole(principal!, "admin") }, secrets,
        );
        await audit(actorOf(principal!), "review.decide", "finding", params.findingId, { outcome: body.outcome, state: res.action?.state ?? null, live: res.live });
        return res;
      } catch (e) { return fail(set, e); }
    }, {
      body: t.Object({
        outcome: t.UnionEnum(["supported_tp", "hardening", "refuted_fp", "inconclusive"]),
        resolution: t.Optional(t.Union([t.Literal("remediate"), t.Literal("accepted_risk"), t.Literal("deferred"), t.Literal("wont_fix"), t.Null()])),
        rationale: t.String({ minLength: 1, maxLength: 8000 }),
        evidence: t.Optional(t.Array(t.Object({ file: t.String({ maxLength: 500 }), line: t.Optional(t.Integer({ minimum: 1 })), note: t.Optional(t.String({ maxLength: 500 })) }), { maxItems: 20 })),
        expectedCurrentId: t.Optional(t.Union([t.String(), t.Null()])),
      }),
    })
    .post("/actions/:id/approve", async ({ principal, set, params, body }) => {
      const g = guard(principal, set, "analyst"); if (g) return g;
      if (!isUuid(params.id)) return deny(set, 404, "not found");
      try {
        const a = await getAction(params.id);
        const scope = await scopeOf(principal!);
        if (scope !== "all" && !scope.includes(a.repositoryId)) return deny(set, 403, "no access to this repository");
        const row = await approveAction(params.id, { actor: actorOf(principal!), isAdmin: hasRole(principal!, "admin"), note: body?.note }, secrets);
        await audit(actorOf(principal!), "review.approve", "disposition", row.id, { state: row.state });
        return row;
      } catch (e) { return fail(set, e); }
    }, { body: t.Optional(t.Object({ note: t.Optional(t.String({ maxLength: 2000 })) })) })
    .post("/actions/:id/reject", async ({ principal, set, params, body }) => {
      const g = guard(principal, set, "analyst"); if (g) return g;
      if (!isUuid(params.id)) return deny(set, 404, "not found");
      try {
        const a = await getAction(params.id);
        const scope = await scopeOf(principal!);
        if (scope !== "all" && !scope.includes(a.repositoryId)) return deny(set, 403, "no access to this repository");
        const row = await rejectAction(params.id, { actor: actorOf(principal!), note: body?.note });
        await audit(actorOf(principal!), "review.reject", "disposition", row.id);
        return row;
      } catch (e) { return fail(set, e); }
    }, { body: t.Optional(t.Object({ note: t.Optional(t.String({ maxLength: 2000 })) })) })
    .post("/bulk", async ({ principal, set, body }) => {
      const g = guard(principal, set, "analyst"); if (g) return g;
      const scope = await scopeOf(principal!);
      const results: { id: string; ok: boolean; state?: string; error?: string }[] = [];
      for (const id of body.ids) {
        try {
          const a = await getAction(id);
          if (scope !== "all" && !scope.includes(a.repositoryId)) { results.push({ id, ok: false, error: "no access" }); continue; }
          const row = body.decision === "approve"
            ? await approveAction(id, { actor: actorOf(principal!), isAdmin: hasRole(principal!, "admin"), note: body.note }, secrets)
            : await rejectAction(id, { actor: actorOf(principal!), note: body.note });
          results.push({ id, ok: true, state: row.state });
        } catch (e) { results.push({ id, ok: false, error: e instanceof Error ? e.message : String(e) }); }
      }
      await audit(actorOf(principal!), `review.bulk-${body.decision}`, "disposition", null, { n: body.ids.length, ok: results.filter((r) => r.ok).length });
      return { results };
    }, { body: t.Object({ ids: t.Array(t.String({ format: "uuid" }), { minItems: 1, maxItems: 200 }), decision: t.Union([t.Literal("approve"), t.Literal("reject")]), note: t.Optional(t.String({ maxLength: 2000 })) }) });

  return new Elysia().use(policy).use(review);
}
