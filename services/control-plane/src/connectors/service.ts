/**
 * Connector instances: CRUD, write-only secrets, CI push tokens, connection tests, and the durable
 * sync queue (sync_run, claimed under a lease like analysis_job). The definition (definitions.ts)
 * holds the tool-specific code; this module holds none.
 */
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { and, desc, eq, inArray, lt, sql } from "drizzle-orm";
import { db, schema } from "@agentic-security-review/ingestion/db";
import { canAccessRepo } from "@agentic-security-review/ingestion/auth";
import type { SecretStore } from "../secrets/store.ts";
import { isValidCron } from "./cron.ts";
import { catalogEntry, definitionOf, secretFields, validateConfig } from "./definitions.ts";
import { ConfigError, type ConnectorDefinition, type PushMeta, type SyncContext, type SyncResult } from "./types.ts";

export type Connector = typeof schema.connector.$inferSelect;
export type SyncRun = typeof schema.syncRun.$inferSelect;

export class ConnectorError extends Error {
  constructor(message: string, readonly status: 400 | 403 | 404 | 409 | 422, readonly field?: string) { super(message); }
}

const sha = (s: string) => createHash("sha256").update(s, "utf8").digest("hex");

function mustDefinition(key: string): ConnectorDefinition {
  const d = definitionOf(key);
  if (!d) throw new ConnectorError(`unknown connector type "${key}"`, 400);
  if (d.status === "planned") throw new ConnectorError(`${d.name} is planned — ${d.todayVia ?? "not available yet"}`, 422);
  return d;
}

/** What the API returns for a connector (never a secret or a token hash). */
export async function connectorView(c: Connector, secrets: SecretStore) {
  const d = definitionOf(c.definitionKey);
  const stored = secrets.available ? await secrets.list(c.id) : [];
  return {
    id: c.id, definitionKey: c.definitionKey, name: c.name, enabled: c.enabled, config: c.config, schedule: c.schedule,
    status: c.status, lastSyncAt: c.lastSyncAt, lastSyncStatus: c.lastSyncStatus, lastError: c.lastError,
    ingestTokenHint: c.ingestTokenHint, repoGrants: c.repoGrants, createdBy: c.createdBy, createdAt: c.createdAt, updatedAt: c.updatedAt,
    definition: d ? catalogEntry(d) : null,
    secrets: d ? secretFields(d).map((f) => ({ field: f.key, label: f.label, set: stored.some((s) => s.field === f.key), hint: stored.find((s) => s.field === f.key)?.hint ?? null, updatedAt: stored.find((s) => s.field === f.key)?.updatedAt ?? null })) : [],
  };
}

/** Findings each connector contributed (by the tool keys its scans are recorded under). */
export async function contributionByTool(): Promise<Map<string, { findings: number; open: number }>> {
  const rows = await db.execute<{ key: string; findings: number; open: number }>(sql`
    select t.key, count(distinct o.finding_id)::int as findings,
      count(distinct o.finding_id) filter (where not exists (
        select 1 from verdict v where v.finding_id = o.finding_id and v.decided_by = 'human' and v.superseded = false))::int as open
    from observation o join tool t on t.id = o.tool_id group by t.key`);
  const list = (rows as unknown as { rows?: { key: string; findings: number; open: number }[] }).rows ?? (rows as unknown as { key: string; findings: number; open: number }[]);
  return new Map(list.map((r) => [r.key, { findings: Number(r.findings), open: Number(r.open) }]));
}

export async function listConnectors(secrets: SecretStore) {
  const rows = await db.select().from(schema.connector).orderBy(schema.connector.name);
  const contrib = await contributionByTool();
  return Promise.all(rows.map(async (c) => {
    const d = definitionOf(c.definitionKey);
    const keys = d?.toolKeys(c.config) ?? [];
    const totals = keys.reduce((a, k) => ({ findings: a.findings + (contrib.get(k)?.findings ?? 0), open: a.open + (contrib.get(k)?.open ?? 0) }), { findings: 0, open: 0 });
    return { ...(await connectorView(c, secrets)), toolKeys: keys, contribution: totals };
  }));
}

export async function getConnector(id: string): Promise<Connector> {
  const [c] = await db.select().from(schema.connector).where(eq(schema.connector.id, id)).limit(1);
  if (!c) throw new ConnectorError("connector not found", 404);
  return c;
}

function checkSchedule(d: ConnectorDefinition, schedule: string | null | undefined) {
  if (!schedule) return null;
  if (!d.capabilities.schedule) throw new ConnectorError(`${d.name} cannot be scheduled`, 400, "schedule");
  if (!isValidCron(schedule)) throw new ConnectorError("schedule must be a 5-field cron expression (e.g. 0 2 * * *)", 400, "schedule");
  return schedule.trim();
}

async function applySecrets(d: ConnectorDefinition, connectorId: string, input: Record<string, string | null> | undefined, secrets: SecretStore, actor: string) {
  if (!input) return;
  const allowed = new Set(secretFields(d).map((f) => f.key));
  for (const [field, value] of Object.entries(input)) {
    if (!allowed.has(field)) throw new ConnectorError(`"${field}" is not a secret field of ${d.name}`, 400, field);
    if (value === null || value === "") await secrets.remove(connectorId, field);
    else await secrets.put(connectorId, field, value, actor);
  }
}

/**
 * Bridge the stored GitLab connector token into the process environment so the adjudicator's source
 * client (evidence.ts `gitlabToken()` reads GITLAB_TOKEN / GITLAB_URL) can fetch code at the scanned
 * revision. Without it a valid, UI-configured token sits unused in the secret store and every verdict
 * falls back to scanner snippets (Inconclusive). `force` overwrites a value already in the env (right
 * after an operator saves or rotates the token); boot hydration only fills an empty env, so an
 * explicit GITLAB_TOKEN in the environment still wins. Returns true when the env was (re)set.
 */
export async function syncGitlabEnv(secrets: SecretStore, opts: { force?: boolean } = {}): Promise<boolean> {
  if (!opts.force && process.env.GITLAB_TOKEN) return false;
  if (!secrets.available) return false;
  const [c] = await db.select().from(schema.connector)
    .where(and(eq(schema.connector.definitionKey, "gitlab"), eq(schema.connector.enabled, true)))
    .orderBy(desc(schema.connector.updatedAt)).limit(1);
  if (!c) return false;
  const token = await secrets.get(c.id, "token");
  if (!token) return false;
  process.env.GITLAB_TOKEN = token;
  const base = (c.config as { baseUrl?: unknown }).baseUrl;
  if (typeof base === "string" && base) process.env.GITLAB_URL = base;
  return true;
}

/** A fresh CI ingest token (shown once). */
function newIngestToken() {
  const token = `asast_ci_${randomBytes(24).toString("base64url")}`;
  return { token, hash: sha(token), hint: "asast_ci_…" };
}

export interface ConnectorInput {
  definitionKey: string; name: string; config?: Record<string, unknown>; schedule?: string | null;
  enabled?: boolean; repoGrants?: string[]; secrets?: Record<string, string | null>;
}

export async function createConnector(input: ConnectorInput, secrets: SecretStore, actor: string) {
  const d = mustDefinition(input.definitionKey);
  let config: Record<string, unknown>;
  try { config = validateConfig(d, input.config ?? {}); } catch (e) { if (e instanceof ConfigError) throw new ConnectorError(e.message, 400, e.field); throw e; }
  const missing = secretFields(d).filter((f) => f.required && !input.secrets?.[f.key]);
  if (missing.length) throw new ConnectorError(`${missing.map((f) => f.label).join(", ")} required`, 400, missing[0]!.key);
  if (secretFields(d).length && !secrets.available) throw new ConnectorError("connector secrets are disabled on this server (SECRETS_MASTER_KEY not set)", 422);
  const token = d.capabilities.push ? newIngestToken() : null;
  const [row] = await db.insert(schema.connector).values({
    definitionKey: d.key, name: input.name.trim(), config, schedule: checkSchedule(d, input.schedule), enabled: input.enabled ?? true,
    repoGrants: d.capabilities.push ? (input.repoGrants?.length ? input.repoGrants : ["*"]) : [],
    ingestTokenSha256: token?.hash ?? null, ingestTokenHint: token?.hint ?? null,
    status: d.mode === "push" || d.mode === "agentic" ? "never_synced" : "never_synced", createdBy: actor,
  }).onConflictDoNothing().returning();
  if (!row) throw new ConnectorError(`a connector named "${input.name}" already exists`, 409, "name");
  await applySecrets(d, row.id, input.secrets, secrets, actor);
  if (d.key === "gitlab" && input.secrets?.token) await syncGitlabEnv(secrets, { force: true });
  return { connector: row, ingestToken: token?.token ?? null };
}

export async function updateConnector(id: string, input: Partial<ConnectorInput>, secrets: SecretStore, actor: string) {
  const c = await getConnector(id);
  const d = mustDefinition(c.definitionKey);
  const set: Partial<typeof schema.connector.$inferInsert> = { updatedAt: new Date() };
  if (input.name !== undefined) set.name = input.name.trim();
  if (input.enabled !== undefined) { set.enabled = input.enabled; if (!input.enabled) set.status = "disabled"; else if (c.status === "disabled") set.status = "never_synced"; }
  if (input.config !== undefined) {
    try { set.config = validateConfig(d, { ...c.config, ...input.config }); } catch (e) { if (e instanceof ConfigError) throw new ConnectorError(e.message, 400, e.field); throw e; }
  }
  if (input.schedule !== undefined) set.schedule = checkSchedule(d, input.schedule);
  if (input.repoGrants !== undefined && d.capabilities.push) set.repoGrants = input.repoGrants;
  await applySecrets(d, id, input.secrets, secrets, actor);
  // A GitLab token saved/cleared here takes effect immediately for in-process source fetching.
  if (d.key === "gitlab" && input.secrets && "token" in input.secrets) {
    if (input.secrets.token) await syncGitlabEnv(secrets, { force: true });
    else delete process.env.GITLAB_TOKEN;
  }
  try {
    const [row] = await db.update(schema.connector).set(set).where(eq(schema.connector.id, id)).returning();
    return row!;
  } catch (e) {
    if (String(e).includes("connector_name_uq")) throw new ConnectorError(`a connector named "${input.name}" already exists`, 409, "name");
    throw e;
  }
}

export async function deleteConnector(id: string) {
  await getConnector(id);
  await db.delete(schema.connector).where(eq(schema.connector.id, id));
}

export async function rotateIngestToken(id: string) {
  const c = await getConnector(id);
  if (!mustDefinition(c.definitionKey).capabilities.push) throw new ConnectorError("this connector does not receive pushes", 400);
  const t = newIngestToken();
  await db.update(schema.connector).set({ ingestTokenSha256: t.hash, ingestTokenHint: t.hint, updatedAt: new Date() }).where(eq(schema.connector.id, id));
  return t.token;
}

export function ciSnippetFor(c: Connector, publicUrl: string): string | null {
  const d = definitionOf(c.definitionKey);
  if (!d?.push) return null;
  return d.push.ciSnippet({ endpoint: `${publicUrl}/api/connectors/${c.id}/ingest`, tokenVar: "AGENTIC_SAST_TOKEN", config: c.config });
}

// ─── sync queue ────────────────────────────────────────────────────────────────

export async function enqueueSync(connectorId: string, trigger: "manual" | "schedule" | "test", actor: string): Promise<SyncRun> {
  const c = await getConnector(connectorId);
  const d = mustDefinition(c.definitionKey);
  if (trigger !== "test" && !d.capabilities.sync) throw new ConnectorError(`${d.name} does not pull — it receives pushes from CI`, 400);
  if (trigger === "test" && !d.capabilities.test) throw new ConnectorError(`${d.name} has no connection test`, 400);
  if (!c.enabled) throw new ConnectorError("connector is disabled", 409);
  const [active] = await db.select().from(schema.syncRun)
    .where(and(eq(schema.syncRun.connectorId, connectorId), inArray(schema.syncRun.status, ["queued", "running"]), eq(schema.syncRun.trigger, trigger))).limit(1);
  if (active) return active;
  const [row] = await db.insert(schema.syncRun).values({ connectorId, trigger, requestedBy: actor }).returning();
  return row!;
}

export function listSyncRuns(connectorId: string, limit = 20) {
  return db.select().from(schema.syncRun).where(eq(schema.syncRun.connectorId, connectorId)).orderBy(desc(schema.syncRun.createdAt)).limit(Math.min(limit, 100));
}

/** Atomically claim the oldest queued sync. */
export async function claimSync(workerId: string, leaseMs: number): Promise<SyncRun | null> {
  return db.transaction(async (tx) => {
    const [next] = await tx.select({ id: schema.syncRun.id }).from(schema.syncRun).where(eq(schema.syncRun.status, "queued"))
      .orderBy(schema.syncRun.createdAt).limit(1).for("update", { skipLocked: true });
    if (!next) return null;
    const [r] = await tx.update(schema.syncRun).set({
      status: "running", attempt: sql`${schema.syncRun.attempt} + 1`, leaseOwner: workerId, startedAt: sql`now()`,
      leaseExpiresAt: sql`now() + (${leaseMs} * interval '1 millisecond')`,
    }).where(and(eq(schema.syncRun.id, next.id), eq(schema.syncRun.status, "queued"))).returning();
    return r ?? null;
  });
}

/** A sync whose worker died: failed (a pull may have partially persisted — idempotent upserts make a rerun safe). */
export async function recoverExpiredSyncs() {
  return db.update(schema.syncRun).set({ status: "failed", error: "the worker was lost during the sync (re-run it — ingestion is idempotent)", finishedAt: sql`now()`, leaseOwner: null })
    .where(and(eq(schema.syncRun.status, "running"), lt(schema.syncRun.leaseExpiresAt, sql`now()`))).returning({ id: schema.syncRun.id });
}

/** Execute one claimed sync (test or pull) and record the outcome on the run and the connector. */
export async function executeSync(run: SyncRun, secrets: SecretStore, o: { leaseMs: number; workerId: string }): Promise<SyncRun> {
  const c = await getConnector(run.connectorId);
  const d = mustDefinition(c.definitionKey);
  const log: { at: string; level: "info" | "warn" | "error"; message: string }[] = [];
  const ac = new AbortController();
  const lease = setInterval(() => {
    db.update(schema.syncRun).set({ leaseExpiresAt: sql`now() + (${o.leaseMs} * interval '1 millisecond')` })
      .where(and(eq(schema.syncRun.id, run.id), eq(schema.syncRun.leaseOwner, o.workerId))).returning({ id: schema.syncRun.id })
      .then((r) => { if (!r.length) ac.abort(); }).catch(() => {});
  }, Math.max(1000, o.leaseMs / 3));
  const ctx: SyncContext = {
    connectorId: c.id, config: c.config, signal: ac.signal,
    secret: (f) => secrets.get(c.id, f),
    log: (level, message) => { log.push({ at: new Date().toISOString(), level, message: message.slice(0, 500) }); },
  };
  let status: "succeeded" | "failed" = "succeeded", error: string | null = null, stats: Record<string, unknown> = {};
  try {
    if (run.trigger === "test") {
      const r = await d.test!(ctx);
      stats = { test: r };
      if (!r.ok) { status = "failed"; error = r.message; }
      ctx.log(r.ok ? "info" : "error", r.message);
    } else {
      const r: SyncResult = await d.sync!(ctx);
      stats = { ...r };
    }
  } catch (e) {
    status = "failed"; error = e instanceof Error ? e.message : String(e);
    ctx.log("error", error);
  } finally { clearInterval(lease); }
  const [done] = await db.update(schema.syncRun).set({ status, error, stats, log, finishedAt: sql`now()`, leaseOwner: null })
    .where(eq(schema.syncRun.id, run.id)).returning();
  await db.update(schema.connector).set({
    status: status === "succeeded" ? "healthy" : "failing", lastSyncAt: sql`now()`, lastSyncStatus: `${run.trigger}:${status}`, lastError: error, updatedAt: sql`now()`,
  }).where(eq(schema.connector.id, c.id));
  return done!;
}

// ─── CI push ───────────────────────────────────────────────────────────────────

/** Authenticate a CI push to one connector by its ingest token; check the repository grant. */
export async function authorizePush(connectorId: string, authorization: string | undefined, repo: string): Promise<Connector> {
  const c = await getConnector(connectorId).catch(() => null);
  const m = /^Bearer\s+(\S+)$/i.exec(authorization ?? "");
  if (!c || !m || !c.ingestTokenSha256) throw new ConnectorError("invalid connector token", 403);
  const a = Buffer.from(sha(m[1]!), "hex"), b = Buffer.from(c.ingestTokenSha256, "hex");
  if (a.length !== b.length || !timingSafeEqual(a, b)) throw new ConnectorError("invalid connector token", 403);
  if (!c.enabled) throw new ConnectorError("connector is disabled", 409);
  if (!canAccessRepo({ id: "ci", name: "ci", roles: ["ingest"], repos: c.repoGrants, mode: "tokens" }, repo)) throw new ConnectorError(`this token may not write ${repo}`, 403);
  return c;
}

export async function ingestPush(c: Connector, body: Uint8Array, meta: PushMeta): Promise<{ run: SyncRun; result: SyncResult }> {
  const d = mustDefinition(c.definitionKey);
  if (!d.ingest) throw new ConnectorError(`${d.name} does not accept pushes`, 400);
  const [run] = await db.insert(schema.syncRun).values({ connectorId: c.id, trigger: "push", status: "running", requestedBy: `ci:${meta.repo}`, startedAt: new Date(), attempt: 1 }).returning();
  try {
    const result = await d.ingest(body, meta, c.config);
    const [done] = await db.update(schema.syncRun).set({ status: "succeeded", stats: { ...result, repo: meta.repo, commit: meta.commit ?? null }, finishedAt: sql`now()` }).where(eq(schema.syncRun.id, run!.id)).returning();
    await db.update(schema.connector).set({ status: "healthy", lastSyncAt: sql`now()`, lastSyncStatus: "push:succeeded", lastError: null, updatedAt: sql`now()` }).where(eq(schema.connector.id, c.id));
    return { run: done!, result };
  } catch (e) {
    const msg = e instanceof Error ? e.message : String(e);
    await db.update(schema.syncRun).set({ status: "failed", error: msg, finishedAt: sql`now()` }).where(eq(schema.syncRun.id, run!.id));
    await db.update(schema.connector).set({ status: "degraded", lastSyncAt: sql`now()`, lastSyncStatus: "push:failed", lastError: msg, updatedAt: sql`now()` }).where(eq(schema.connector.id, c.id));
    throw e instanceof ConfigError ? new ConnectorError(msg, 422) : e;
  }
}
