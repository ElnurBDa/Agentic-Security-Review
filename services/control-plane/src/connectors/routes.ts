/** /api/connectors — catalog, instances (admin writes), syncs, CI push endpoint, push contracts. */
import { Elysia, t } from "elysia";
import { FINDING_CLASSES, type FindingClass } from "@agentic-security-review/domain";
import { discoverRepositories } from "@agentic-security-review/ingestion/discovery";
import { audit } from "../audit.ts";
import type { Deps } from "../deps.ts";
import { actorOf, deny, guard, isUuid, withAuth, type SetStatus } from "../http/context.ts";
import { CONNECTOR_DEFINITIONS, catalogEntry, HypothesisPush } from "./definitions.ts";
import {
  ciSnippetFor, connectorView, ConnectorError, createConnector, deleteConnector, enqueueSync, getConnector,
  authorizePush, ingestPush, listConnectors, listSyncRuns, rotateIngestToken, updateConnector,
} from "./service.ts";

const fail = (set: SetStatus, e: unknown) => {
  if (e instanceof ConnectorError) return deny(set, e.status, e.message, e.field ? { field: e.field } : undefined);
  throw e;
};

const ConnectorBody = t.Object({
  definitionKey: t.String({ maxLength: 64 }),
  name: t.String({ minLength: 2, maxLength: 80 }),
  config: t.Optional(t.Record(t.String(), t.Unknown())),
  schedule: t.Optional(t.Union([t.Null(), t.String({ maxLength: 64 })])),
  enabled: t.Optional(t.Boolean()),
  repoGrants: t.Optional(t.Array(t.String({ minLength: 1, maxLength: 300 }), { maxItems: 100 })),
  secrets: t.Optional(t.Record(t.String(), t.Union([t.Null(), t.String({ maxLength: 4096 })]))),
});

export function connectorRoutes(deps: Deps) {
  const { config, secrets } = deps;
  const authed = new Elysia({ prefix: "/api/connectors" }).use(withAuth(config.auth))
    .get("/catalog", ({ principal, set }) => {
      const g = guard(principal, set, "viewer"); if (g) return g;
      return { definitions: CONNECTOR_DEFINITIONS.map(catalogEntry), secretsAvailable: secrets.available };
    })
    .get("/contracts/hypotheses", ({ principal, set }) => {
      const g = guard(principal, set, "viewer"); if (g) return g;
      return { schema: HypothesisPush };
    })
    .get("/", async ({ principal, set }) => {
      const g = guard(principal, set, "viewer"); if (g) return g;
      return listConnectors(secrets);
    })
    .post("/", async ({ principal, set, body }) => {
      const g = guard(principal, set, "admin"); if (g) return g;
      try {
        const r = await createConnector(body, secrets, actorOf(principal!));
        await audit(actorOf(principal!), "connector.create", "connector", r.connector.id, { definitionKey: body.definitionKey, name: body.name });
        set.status = 201;
        return { connector: await connectorView(r.connector, secrets), ingestToken: r.ingestToken, ciSnippet: ciSnippetFor(r.connector, config.publicUrl) };
      } catch (e) { return fail(set, e); }
    }, { body: ConnectorBody })
    .get("/:id", async ({ principal, set, params }) => {
      const g = guard(principal, set, "viewer"); if (g) return g;
      if (!isUuid(params.id)) return deny(set, 404, "not found");
      try {
        const c = await getConnector(params.id);
        return { connector: await connectorView(c, secrets), syncs: await listSyncRuns(c.id, 25), ciSnippet: ciSnippetFor(c, config.publicUrl), endpoint: `${config.publicUrl}/api/connectors/${c.id}/ingest` };
      } catch (e) { return fail(set, e); }
    })
    .patch("/:id", async ({ principal, set, params, body }) => {
      const g = guard(principal, set, "admin"); if (g) return g;
      if (!isUuid(params.id)) return deny(set, 404, "not found");
      try {
        const c = await updateConnector(params.id, body, secrets, actorOf(principal!));
        await audit(actorOf(principal!), "connector.update", "connector", c.id, { fields: Object.keys(body), secrets: Object.keys(body.secrets ?? {}) });
        return connectorView(c, secrets);
      } catch (e) { return fail(set, e); }
    }, { body: t.Partial(t.Omit(ConnectorBody, ["definitionKey"])) })
    .delete("/:id", async ({ principal, set, params }) => {
      const g = guard(principal, set, "admin"); if (g) return g;
      if (!isUuid(params.id)) return deny(set, 404, "not found");
      try { await deleteConnector(params.id); await audit(actorOf(principal!), "connector.delete", "connector", params.id); return { ok: true }; }
      catch (e) { return fail(set, e); }
    })
    .post("/:id/test", async ({ principal, set, params }) => {
      const g = guard(principal, set, "admin"); if (g) return g;
      if (!isUuid(params.id)) return deny(set, 404, "not found");
      try { set.status = 202; return await enqueueSync(params.id, "test", actorOf(principal!)); }
      catch (e) { return fail(set, e); }
    })
    .post("/:id/sync", async ({ principal, set, params }) => {
      const g = guard(principal, set, "analyst"); if (g) return g;
      if (!isUuid(params.id)) return deny(set, 404, "not found");
      try {
        const r = await enqueueSync(params.id, "manual", actorOf(principal!));
        await audit(actorOf(principal!), "connector.sync", "connector", params.id);
        set.status = 202; return r;
      } catch (e) { return fail(set, e); }
    })
    // Map repositories in the Hypothesis Base (keyed by scanner app name) to their GitLab projects,
    // so the adjudicator can fetch source at the scanned revision (else verdicts stay snippet-only).
    .post("/:id/discover", async ({ principal, set, params }) => {
      const g = guard(principal, set, "admin"); if (g) return g;
      if (!isUuid(params.id)) return deny(set, 404, "not found");
      try {
        const c = await getConnector(params.id);
        if (c.definitionKey !== "gitlab") return deny(set, 422, "repository discovery runs on the GitLab connector");
        const r = await discoverRepositories();
        await audit(actorOf(principal!), "connector.discover", "connector", params.id, { matched: r.matched, unmatched: r.unmatched.length });
        return r;
      } catch (e) { return fail(set, e); }
    })
    .post("/:id/rotate-token", async ({ principal, set, params }) => {
      const g = guard(principal, set, "admin"); if (g) return g;
      if (!isUuid(params.id)) return deny(set, 404, "not found");
      try {
        const token = await rotateIngestToken(params.id);
        await audit(actorOf(principal!), "connector.rotate-token", "connector", params.id);
        return { ingestToken: token };
      } catch (e) { return fail(set, e); }
    })
    .get("/:id/syncs", async ({ principal, set, params, query }) => {
      const g = guard(principal, set, "viewer"); if (g) return g;
      if (!isUuid(params.id)) return deny(set, 404, "not found");
      return listSyncRuns(params.id, query.limit ?? 50);
    }, { query: t.Object({ limit: t.Optional(t.Numeric({ minimum: 1, maximum: 100 })) }) });

  // CI push: authenticated by the connector's own ingest token (not a user session).
  const push = new Elysia({ prefix: "/api/connectors" })
    .post("/:id/ingest", async ({ params, query, request, headers, set }) => {
      if (!isUuid(params.id)) return deny(set, 404, "not found");
      try {
        const c = await authorizePush(params.id, headers.authorization, query.repo);
        const body = new Uint8Array(await request.arrayBuffer());
        if (!body.byteLength) return deny(set, 400, "empty body");
        if (body.byteLength > 256 * 1024 * 1024) return deny(set, 413, "artifact larger than 256 MB");
        const cls = query.class && (FINDING_CLASSES as readonly string[]).includes(query.class) ? (query.class as FindingClass) : undefined;
        const r = await ingestPush(c, body, { repo: query.repo, commit: query.commit, branch: query.branch, filename: query.filename, findingClass: cls });
        set.status = 201;
        return { ok: true, syncRunId: r.run.id, ...r.result };
      } catch (e) { return fail(set, e); }
    }, {
      query: t.Object({
        repo: t.String({ minLength: 1, maxLength: 300 }), commit: t.Optional(t.String({ maxLength: 64 })),
        branch: t.Optional(t.String({ maxLength: 200 })), filename: t.Optional(t.String({ maxLength: 200 })), class: t.Optional(t.String()),
      }),
      parse: "none",
      detail: { tags: ["connectors"], summary: "CI push of a SARIF / FPR / hypotheses artifact (Bearer = the connector's ingest token)" },
    });

  return new Elysia().use(authed).use(push);
}
