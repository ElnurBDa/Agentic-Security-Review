/**
 * /api/hypotheses — the Hypothesis Base browser. Detail, evidence, decisions, hand-off and single
 * assessments stay on the analyst API (/api/findings/:id…, services/ingestion) — one source of truth.
 */
import { Elysia, t } from "elysia";
import { REVIEW_FILTERS, type ReviewFilter } from "@agentic-security-review/ingestion/queries";
import type { Deps } from "../deps.ts";
import { findingGuard, guard, scopeOf, withAuth } from "../http/context.ts";
import { hypothesisActivity, hypothesisFacets, listHypotheses, type HypothesisFilter, type SortKey } from "./queries.ts";

const csv = (s?: string) => (s ? s.split(",").map((x) => x.trim()).filter(Boolean).slice(0, 50) : undefined);

export const HypothesisQuery = t.Object({
  repos: t.Optional(t.String()), severities: t.Optional(t.String()), classes: t.Optional(t.String()), tools: t.Optional(t.String()),
  categories: t.Optional(t.String()), cwes: t.Optional(t.String()), review: t.Optional(t.String()), q: t.Optional(t.String({ maxLength: 200 })),
  hasTrace: t.Optional(t.BooleanString()), suppressed: t.Optional(t.BooleanString()),
  sort: t.Optional(t.Union([t.Literal("severity"), t.Literal("lastSeen"), t.Literal("firstSeen"), t.Literal("title")])),
  offset: t.Optional(t.Numeric({ minimum: 0 })), limit: t.Optional(t.Numeric({ minimum: 1, maximum: 200 })),
});
export type HypothesisQueryInput = typeof HypothesisQuery.static;

export function toFilter(q: Omit<HypothesisQueryInput, "sort" | "offset" | "limit">, scope: string[] | "all"): HypothesisFilter | { error: string } {
  if (q.review && !REVIEW_FILTERS.includes(q.review as ReviewFilter)) return { error: `review must be one of ${REVIEW_FILTERS.join(", ")}` };
  return {
    repositoryIds: scope, repos: csv(q.repos), severities: csv(q.severities), classes: csv(q.classes), tools: csv(q.tools),
    categories: csv(q.categories), cwes: csv(q.cwes), review: q.review as ReviewFilter | undefined, q: q.q,
    hasTrace: q.hasTrace, suppressed: q.suppressed,
  };
}

export function hypothesisRoutes(deps: Deps) {
  return new Elysia({ prefix: "/api/hypotheses" }).use(withAuth(deps.config.auth))
    .get("/", async ({ principal, set, query }) => {
      const g = guard(principal, set, "viewer"); if (g) return g;
      const f = toFilter(query, await scopeOf(principal!));
      if ("error" in f) { set.status = 400; return f; }
      return listHypotheses(f, { sort: query.sort as SortKey | undefined, offset: query.offset, limit: query.limit });
    }, { query: HypothesisQuery })
    .get("/facets", async ({ principal, set, query }) => {
      const g = guard(principal, set, "viewer"); if (g) return g;
      const f = toFilter(query, await scopeOf(principal!));
      if ("error" in f) { set.status = 400; return f; }
      return hypothesisFacets(f);
    }, { query: HypothesisQuery })
    .get("/:id/activity", async ({ principal, set, params }) => {
      const g = guard(principal, set, "viewer") ?? await findingGuard(principal!, params.id, set); if (g) return g;
      return hypothesisActivity(params.id);
    });
}
