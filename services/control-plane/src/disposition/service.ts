/**
 * Disposition (design rule): turn every new AI verdict into a recorded decision about what happens at the
 * source of record. The policy picks the action, the rails (policy.ts) make it safer, and EXECUTION
 * is the existing adjudicator dispatcher (planDisposition / executeDisposition — exact SSC/IQ
 * requests, dry-run by default, live refusals for unresolved targets). A live write happens only
 * when ALL hold: policy mode = live, kill switch released, action effective = auto_close (or an
 * admin approved it), and the dispatcher's own refusal checks pass.
 */
import { and, desc, eq, inArray, isNull, sql } from "drizzle-orm";
import { db, schema } from "@agentic-security-review/ingestion/db";
import { type AnalystDecisionInput, findingDetail, recordAnalystDecision } from "@agentic-security-review/ingestion/queries";
import { executeDisposition, planDisposition, provenanceOf, type DispositionPlan } from "@agentic-security-review/adjudicator/disposition";
import type { DispositionMode, DispositionState } from "@agentic-security-review/domain";
import { getSettings } from "../settings/service.ts";
import type { SecretStore } from "../secrets/store.ts";
import { DEFAULT_POLICY, evaluatePolicy, type PolicyRule, type PolicySpec, type VerdictFacts } from "./policy.ts";

const { dispositionPolicy, dispositionAction, verdict, analysisJob, connector } = schema;
export type Policy = typeof dispositionPolicy.$inferSelect;
export type Action = typeof dispositionAction.$inferSelect;
export class DispositionError extends Error { constructor(message: string, readonly status: 400 | 403 | 404 | 409) { super(message); } }

export const LIVE_CONFIRMATION = "ENABLE LIVE WRITE-BACK";
const LEDGER = "./data/disposition/control-plane.jsonl";

export async function activePolicy(): Promise<Policy> {
  const [p] = await db.select().from(dispositionPolicy).where(eq(dispositionPolicy.active, true)).limit(1);
  if (p) return p;
  const [created] = await db.insert(dispositionPolicy).values({
    name: DEFAULT_POLICY.name, description: DEFAULT_POLICY.description, active: true, mode: "shadow",
    floor: DEFAULT_POLICY.floor, minConfidence: DEFAULT_POLICY.minConfidence, rules: DEFAULT_POLICY.rules as never, updatedBy: "system",
  }).onConflictDoNothing().returning();
  if (created) return created;
  const [again] = await db.select().from(dispositionPolicy).where(eq(dispositionPolicy.active, true)).limit(1);
  return again!;
}

export const specOf = (p: Policy): PolicySpec => ({ rules: p.rules as unknown as PolicyRule[], floor: p.floor, minConfidence: p.minConfidence });

export async function savePolicy(input: { name: string; description?: string; rules: PolicyRule[]; floor: PolicySpec["floor"]; minConfidence: number }, actor: string) {
  const ids = new Set<string>();
  for (const r of input.rules) { if (ids.has(r.id)) throw new DispositionError(`duplicate rule id "${r.id}"`, 400); ids.add(r.id); }
  const p = await activePolicy();
  const [row] = await db.update(dispositionPolicy).set({
    name: input.name, description: input.description ?? null, rules: input.rules as never, floor: input.floor, minConfidence: input.minConfidence,
    version: sql`${dispositionPolicy.version} + 1`, updatedBy: actor, updatedAt: new Date(),
  }).where(eq(dispositionPolicy.id, p.id)).returning();
  return row!;
}

export async function setMode(mode: DispositionMode, confirm: string | undefined, actor: string) {
  if (mode === "live" && confirm !== LIVE_CONFIRMATION) throw new DispositionError(`type "${LIVE_CONFIRMATION}" to enable live write-back`, 400);
  const p = await activePolicy();
  const [row] = await db.update(dispositionPolicy).set({ mode, updatedBy: actor, updatedAt: new Date(), version: sql`${dispositionPolicy.version} + 1` }).where(eq(dispositionPolicy.id, p.id)).returning();
  return row!;
}

/** Source-of-record credentials from the configured connectors (read-only resolution + live writes). */
async function sourceCredentials(secrets: SecretStore) {
  const out: { sscToken?: string; sscBase?: string; iqAuth?: { username: string; password: string }; iqBase?: string } = {};
  if (!secrets.available) return out;
  const rows = await db.select().from(connector).where(and(eq(connector.enabled, true), inArray(connector.definitionKey, ["fortify-ssc", "sonatype-iq"])));
  for (const c of rows) {
    if (c.definitionKey === "fortify-ssc" && !out.sscToken) {
      out.sscToken = (await secrets.get(c.id, "token")) ?? undefined; out.sscBase = String(c.config.baseUrl ?? "");
    } else if (c.definitionKey === "sonatype-iq" && !out.iqAuth) {
      const [u, pw] = [await secrets.get(c.id, "username"), await secrets.get(c.id, "password")];
      if (u && pw) { out.iqAuth = { username: u, password: pw }; out.iqBase = String(c.config.baseUrl ?? ""); }
    }
  }
  return out;
}

async function factsFor(verdictId: string) {
  const [v] = await db.select().from(verdict).where(eq(verdict.id, verdictId)).limit(1);
  if (!v) throw new DispositionError("verdict not found", 404);
  const detail = await findingDetail(v.findingId);
  if (!detail) throw new DispositionError("finding not found", 404);
  const [job] = await db.select().from(analysisJob).where(eq(analysisJob.resultVerdictId, verdictId)).limit(1);
  const prov = provenanceOf(detail);
  const strategy = ((v.provenance ?? {}) as { strategy?: string }).strategy ?? ((job?.config ?? {}) as { strategy?: string }).strategy ?? null;
  const citations = (v.evidence ?? []) as { file: string; line?: number }[];
  const facts: VerdictFacts = {
    outcome: v.outcome, confidence: v.confidence ?? 0, severity: detail.normalizedSeverity, findingClass: detail.findingClass,
    source: prov.source, strategy, citations: citations.length, escalateHuman: v.outcome === "pending" || /^\[CRITICAL TP/.test(v.reasoning ?? ""),
  };
  return { v, detail, job, prov, facts, citations };
}

function planFor(f: Awaited<ReturnType<typeof factsFor>>, creds: Awaited<ReturnType<typeof sourceCredentials>>): DispositionPlan {
  // the policy has already decided WHETHER to write; plan the exact request without re-gating
  return planDisposition(
    { findingId: f.v.findingId, outcome: f.v.outcome as never, confidence: f.facts.confidence, escalateHuman: f.facts.escalateHuman, reasoning: f.v.reasoning ?? "", citations: f.citations },
    f.prov, { minConfidence: 0, noAutoCloseFloor: "critical", sscBase: creds.sscBase || undefined, iqBase: creds.iqBase || undefined },
  );
}

async function run(plan: DispositionPlan, live: boolean, secrets: SecretStore) {
  const creds = await sourceCredentials(secrets);
  const rec = await executeDisposition(plan, { dryRun: !live, ledgerPath: LEDGER, sscToken: creds.sscToken, iqAuth: creds.iqAuth });
  const status = String(rec.status ?? "");
  const state: DispositionState = !live ? "shadowed" : status.startsWith("LIVE 2") ? "executed" : status.startsWith("refused") ? "refused" : status === "ledgered" ? "executed" : "failed";
  return { state, result: { ...rec, ts: new Date().toISOString() } };
}

/** Evaluate + record (+ execute when allowed) the disposition of one AI verdict. Idempotent per verdict. */
export async function applyToVerdict(verdictId: string, secrets: SecretStore): Promise<Action | null> {
  const [existing] = await db.select().from(dispositionAction).where(eq(dispositionAction.verdictId, verdictId)).limit(1);
  if (existing) return existing;
  const f = await factsFor(verdictId);
  if (f.v.decidedBy === "human") return null;
  const policy = await activePolicy();
  const settings = await getSettings();
  const ev = evaluatePolicy(specOf(policy), f.facts);
  const creds = await sourceCredentials(secrets);
  const plan = planFor(f, creds);
  const canLive = policy.mode === "live" && !settings.killSwitch;
  let state: DispositionState; let result: Record<string, unknown> | null = null;
  const rails = [...ev.rails];
  if (ev.effective === "auto_close" && plan.route === "close-at-source") {
    if (!canLive) rails.push({ rail: policy.mode === "live" ? "kill-switch" : "shadow-mode", detail: policy.mode === "live" ? "kill switch engaged — executed as a dry run" : "policy is in shadow mode — executed as a dry run" });
    const r = await run(plan, canLive, secrets); state = r.state; result = r.result;
  } else if (ev.effective === "require_approval" && plan.route === "close-at-source") state = "awaiting_approval";
  else if (ev.effective === "shadow") { const r = await run(plan, false, secrets); state = "shadowed"; result = r.result; }
  else state = "queued_review";
  const [row] = await db.insert(dispositionAction).values({
    verdictId, findingId: f.v.findingId, repositoryId: f.detail.repositoryId, runId: f.job?.runId ?? null, jobId: f.job?.id ?? null,
    policyId: policy.id, policyVersion: policy.version, ruleId: ev.ruleId, requested: ev.requested, effective: ev.effective, rails,
    route: plan.route, source: plan.source, state, plan: plan as unknown as Record<string, unknown>, result,
  }).onConflictDoNothing().returning();
  return row ?? null;
}

/** AI verdicts written by finished jobs that have no disposition yet (the coordinator's sweep). */
export async function pendingVerdicts(limit = 100): Promise<string[]> {
  const rows = await db.select({ id: analysisJob.resultVerdictId }).from(analysisJob)
    .leftJoin(dispositionAction, eq(dispositionAction.verdictId, analysisJob.resultVerdictId))
    .where(and(eq(analysisJob.status, "succeeded"), sql`${analysisJob.resultVerdictId} is not null`, isNull(dispositionAction.id)))
    .orderBy(analysisJob.finishedAt).limit(limit);
  return rows.map((r) => r.id!).filter(Boolean);
}

export async function getAction(id: string): Promise<Action> {
  const [a] = await db.select().from(dispositionAction).where(eq(dispositionAction.id, id)).limit(1);
  if (!a) throw new DispositionError("action not found", 404);
  return a;
}

/** Approve an awaiting write: executes live only with live mode + released kill switch + an admin. */
export async function approveAction(id: string, o: { actor: string; isAdmin: boolean; note?: string }, secrets: SecretStore) {
  const a = await getAction(id);
  if (a.state !== "awaiting_approval") throw new DispositionError(`action is ${a.state}`, 409);
  const policy = await activePolicy();
  const settings = await getSettings();
  const live = policy.mode === "live" && !settings.killSwitch;
  if (live && !o.isAdmin) throw new DispositionError("a live write to the source of record needs the admin role", 403);
  const r = await run(a.plan as unknown as DispositionPlan, live, secrets);
  const [row] = await db.update(dispositionAction).set({
    state: live ? r.state : "approved", result: r.result, decidedBy: o.actor, decidedAt: new Date(), decisionNote: o.note ?? null,
    executedAt: live ? new Date() : null, updatedAt: new Date(),
  }).where(and(eq(dispositionAction.id, id), eq(dispositionAction.state, "awaiting_approval"))).returning();
  if (!row) throw new DispositionError("the action changed while you approved it", 409);
  return row;
}

export async function rejectAction(id: string, o: { actor: string; note?: string }) {
  const a = await getAction(id);
  if (!["awaiting_approval", "queued_review"].includes(a.state)) throw new DispositionError(`action is ${a.state}`, 409);
  const [row] = await db.update(dispositionAction).set({ state: "rejected", decidedBy: o.actor, decidedAt: new Date(), decisionNote: o.note ?? null, updatedAt: new Date() })
    .where(eq(dispositionAction.id, id)).returning();
  return row!;
}

/**
 * A human's decision from the UI (review queue or the finding Decision tab): record the authoritative
 * human verdict (supersede + optimistic concurrency, via `recordAnalystDecision`), then run the matching
 * write-back through the SAME executor the AI uses — a shadow dry-run, or a live SSC/IQ write only when
 * mode=live AND the kill switch is released AND the actor is an admin. Human verdicts bypass the AI policy
 * routing and the no-auto-close floor (`planDisposition({ human: true })`); the live correctness guard is
 * unchanged. The decided finding leaves the review queue because `listActions({ excludeHumanDecided })`
 * drops any finding that now carries a current human verdict.
 */
export async function applyHumanDecision(
  input: AnalystDecisionInput,
  o: { isAdmin: boolean },
  secrets: SecretStore,
): Promise<{ verdict: Awaited<ReturnType<typeof recordAnalystDecision>>; action: Action | null; live: boolean }> {
  const v = await recordAnalystDecision(input); // throws DecisionError (400 / 404 / 409)
  const detail = await findingDetail(v.findingId);
  if (!detail) throw new DispositionError("finding not found", 404);
  const creds = await sourceCredentials(secrets);
  const citations = (v.evidence ?? []) as { file: string; line?: number }[];
  const plan = planDisposition(
    { findingId: v.findingId, outcome: v.outcome as never, confidence: 1, escalateHuman: false, reasoning: v.reasoning ?? "", citations },
    provenanceOf(detail),
    { human: true, sscBase: creds.sscBase || undefined, iqBase: creds.iqBase || undefined },
  );
  const policy = await activePolicy();
  const settings = await getSettings();
  const live = policy.mode === "live" && !settings.killSwitch && o.isAdmin;
  const r = await run(plan, live, secrets);
  const effective = plan.route === "close-at-source" ? "auto_close" : plan.route === "hardening-backlog" ? "hardening_backlog" : "human_review";
  const [action] = await db.insert(dispositionAction).values({
    verdictId: v.id, findingId: v.findingId, repositoryId: detail.repositoryId!, policyId: policy.id, policyVersion: policy.version,
    ruleId: null, requested: effective, effective, rails: [], route: plan.route, source: plan.source,
    state: r.state, plan: plan as unknown as Record<string, unknown>, result: r.result,
    decidedBy: `user:${input.actorId}`, decidedAt: new Date(), decisionNote: input.rationale.slice(0, 2000),
    executedAt: r.state === "executed" ? new Date() : null,
  }).onConflictDoNothing().returning();
  return { verdict: v, action: action ?? null, live };
}

export async function listActions(scope: string[] | "all", o: { states?: string[]; limit?: number; offset?: number; excludeHumanDecided?: boolean } = {}) {
  const conds = [];
  if (o.states?.length) conds.push(inArray(dispositionAction.state, o.states as never[]));
  if (scope !== "all") { if (!scope.length) return []; conds.push(inArray(dispositionAction.repositoryId, scope)); }
  // The review queue hides a finding once a person has decided it: a current (non-superseded) human
  // verdict always wins, so any pending AI action on that finding is moot.
  if (o.excludeHumanDecided) conds.push(sql`not exists (select 1 from ${verdict} hv where hv.finding_id = ${dispositionAction.findingId} and hv.decided_by = 'human' and hv.superseded = false)`);
  return db.select({
    action: dispositionAction,
    finding: { id: schema.finding.id, title: schema.finding.title, severity: schema.finding.normalizedSeverity, findingClass: schema.finding.findingClass, category: schema.finding.category, file: sql<string | null>`${schema.finding.primaryLocation}->>'file'`, line: sql<number | null>`(${schema.finding.primaryLocation}->>'line')::int` },
    verdict: { outcome: verdict.outcome, confidence: verdict.confidence, reasoning: verdict.reasoning, evidence: verdict.evidence, createdAt: verdict.createdAt },
    repository: schema.repository.pathWithNamespace,
  }).from(dispositionAction)
    .innerJoin(schema.finding, eq(schema.finding.id, dispositionAction.findingId))
    .innerJoin(verdict, eq(verdict.id, dispositionAction.verdictId))
    .innerJoin(schema.repository, eq(schema.repository.id, dispositionAction.repositoryId))
    .where(conds.length ? and(...conds) : undefined)
    .orderBy(sql`case ${dispositionAction.state} when 'awaiting_approval' then 0 when 'queued_review' then 1 else 2 end`, sql`${schema.finding.normalizedSeverity} asc`, desc(dispositionAction.createdAt))
    .limit(Math.min(o.limit ?? 100, 500)).offset(o.offset ?? 0);
}

/** Preview what the active policy would do with a verdict (no write). */
export async function previewVerdict(verdictId: string, secrets: SecretStore) {
  const f = await factsFor(verdictId);
  const policy = await activePolicy();
  return { facts: f.facts, evaluation: evaluatePolicy(specOf(policy), f.facts), plan: planFor(f, await sourceCredentials(secrets)), mode: policy.mode };
}
