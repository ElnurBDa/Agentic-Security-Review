/**
 * Shared read queries over the Hypothesis Base. Used by the API (dashboards / external) and
 * directly by Phase 1 (the adjudication controller reads its work queue from here).
 */
import { AsyncLocalStorage } from "node:async_hooks";
import { and, count, desc, eq, exists, inArray, notExists, sql, type SQL } from "drizzle-orm";
import { db } from "./index.ts";
import { finding, groundTruthEvalLog, groundTruthLabel, observation, repository, strategyResult, tool, verdict, type ObservationSourceState } from "./schema.ts";

/**
 * Diversity-maximising sample: round-robin across every category so a large N spans the whole
 * taxonomy (not just the biggest buckets), preferring non-Fortify sources and spreading across
 * repositories within each category. Mixes finding classes (sast/sca/secret) for source variety.
 */
export async function sampleDiverseFindings(opts: { limit: number }) {
  const rows = await db.execute(sql`
    with f_src as (
      select f.id, f.title, f.normalized_severity as severity, f.category, f.repository_id as repo,
        (select t.key from observation o join tool t on t.id = o.tool_id where o.finding_id = f.id limit 1) as tool
      from finding f
      where f.finding_class in ('sast','sca','secret','iac','container')
    ),
    ranked as (
      select id, title, severity, category,
        row_number() over (
          partition by coalesce(category, 'uncategorized')
          order by (case when tool is distinct from 'fortify-fpr' then 0 else 1 end), repo, id
        ) as rn
      from f_src
    )
    select id, title, severity from ranked
    order by rn, category
    limit ${opts.limit}
  `);
  return (rows as unknown as { rows?: any[] }).rows ?? (rows as unknown as any[]);
}

/** A finding with everything an adjudicator needs: repo, observations (with traces), verdicts. */
export async function findingDetail(id: string) {
  return db.query.finding.findFirst({
    where: eq(finding.id, id),
    with: {
      repository: true,
      observations: {
        with: {
          codeFlows: true, tool: true, vulnerability: true,
          scan: { columns: { commitSha: true, branch: true, sourceRef: true, scannedAt: true, ingestedAt: true } },
        },
      },
      verdicts: { orderBy: (v, { desc }) => [desc(v.createdAt)] },
    },
  });
}

export interface AdjudicationFilter {
  repositoryId?: string;
  findingClass?: "sast" | "sca" | "secret" | "iac" | "dast" | "container";
  limit?: number;
}

/**
 * The Phase-1 work queue: findings with no verdict yet (never adjudicated, and not pre-labelled
 * by an imported human verdict). Defaults to SAST — SCA routes differently (design rule).
 */
export async function findingsNeedingAdjudication(opts: AdjudicationFilter = {}) {
  const conds = [
    eq(finding.findingClass, opts.findingClass ?? "sast"),
    notExists(db.select({ one: verdict.id }).from(verdict).where(eq(verdict.findingId, finding.id))),
  ];
  if (opts.repositoryId) conds.push(eq(finding.repositoryId, opts.repositoryId));
  return db.query.finding.findMany({
    where: and(...conds),
    with: { observations: { with: { codeFlows: true } } },
    // normalized_severity enum is declared critical→info, so ASC = most severe first.
    orderBy: [finding.normalizedSeverity, desc(finding.lastSeenAt)],
    limit: Math.min(opts.limit ?? 50, 500),
  });
}

/** Inside an analysis job, the (unchanged, frozen) runner's production write is CAPTURED instead of
 *  inserted; the job worker inserts it in the transaction that finalizes the job, after re-checking
 *  the lease and the human-decision guard (src/db/jobs.ts). Outside a job context this is inert. */
export type VerdictInsert = Parameters<typeof writeVerdict>[0];
export const verdictCapture = new AsyncLocalStorage<{ rows: VerdictInsert[] }>();

/** Write an adjudication verdict (human or agent). Enforces the "citation required" rule for TP/FP. */
export async function writeVerdict(v: {
  findingId: string;
  outcome: "supported_tp" | "refuted_fp" | "inconclusive" | "pending" | "hardening";
  decidedBy: "validation_agent" | "adjudicator" | "human";
  confidence?: number;
  reasoning?: string;
  evidence?: Array<{ file: string; line?: number; note?: string }>;
  transcriptRef?: string;
  commitSha?: string;
  provenance?: Record<string, unknown>;
}) {
  if ((v.outcome === "supported_tp" || v.outcome === "refuted_fp" || v.outcome === "hardening") && !(v.evidence?.length)) {
    throw new Error("a TP/FP/hardening verdict requires at least one cited piece of evidence");
  }
  const capture = verdictCapture.getStore();
  if (capture && v.decidedBy !== "human") {
    capture.rows.push(v);
    return { ...v, id: null } as unknown as typeof verdict.$inferSelect;
  }
  // Defence in depth (the adjudicator also checks): an agent verdict never lands on a finding
  // that carries a current human verdict — the human decision stays authoritative.
  if (v.decidedBy !== "human") {
    const [human] = await db.select({ id: verdict.id }).from(verdict).where(and(
      eq(verdict.findingId, v.findingId), eq(verdict.decidedBy, "human"), eq(verdict.superseded, false))).limit(1);
    if (human) throw new Error(`finding ${v.findingId} has a human verdict — refusing to write a ${v.decidedBy} verdict`);
  }
  const [row] = await db.insert(verdict).values(v).returning();
  return row;
}

/**
 * A finding is STALE when it was absent from the latest scan of every source that ever reported it
 * (same repo + tool + source ref — e.g. one SSC project-version/engine, one CI upload name). Its
 * evidence describes code the scanner no longer flags, so production must not commit a verdict on it.
 */
export async function isStaleFinding(findingId: string): Promise<boolean> {
  const res = await db.execute(sql`
    with srcs as (
      select distinct s.repository_id, s.tool_id, coalesce(s.source_ref, '') as ref
      from observation o join scan s on s.id = o.scan_id where o.finding_id = ${findingId}
    ),
    latest as (
      select (select s2.id from scan s2
              where s2.repository_id = srcs.repository_id and s2.tool_id = srcs.tool_id
                and coalesce(s2.source_ref, '') = srcs.ref
              order by s2.ingested_at desc limit 1) as scan_id
      from srcs
    )
    select (exists (select 1 from srcs)
            and not exists (select 1 from observation o join latest l on l.scan_id = o.scan_id
                            where o.finding_id = ${findingId})) as stale
  `);
  const rows = (res as unknown as { rows?: any[] }).rows ?? (res as unknown as any[]);
  return rows[0]?.stale === true;
}

/** Review state of a finding, derived from its verdicts (never stored):
 *  decided = a current human DECISION exists (analyst in this app, or an explicit imported analysis
 *  label such as Fortify "Analysis" / IQ status); ai_assessed = agent verdicts only — still needs a
 *  human; unreviewed = neither. Legacy suppression/waiver rows (below) are scanner state, not decisions. */
export type ReviewStatus = "unreviewed" | "ai_assessed" | "decided";
export const REVIEW_FILTERS = ["open", "unreviewed", "ai_assessed", "decided"] as const;
export type ReviewFilter = typeof REVIEW_FILTERS[number];

/** Before design rule the adapters stored bare source suppression / IQ waivers as imported human
 *  `refuted_fp` rows ("Suppressed in SSC|FPR", "IQ security policy waived"). Those rows are kept as
 *  they are (no historical rewrite) but read as SCANNER STATE — never as a decision, a false positive
 *  or accepted risk. They still block agent writes (conservative; the frozen runner treats any
 *  current human row as authoritative). */
const LEGACY_SOURCE_STATE_RE = /^(suppressed in (ssc|fpr)|iq security policy waived)/i;
export function legacySourceState(v: { decidedBy: string; actor?: string | null; reasoning?: string | null }): "suppressed" | "waived" | null {
  if (v.decidedBy !== "human" || !(v.actor == null || v.actor.startsWith("import:"))) return null;
  const m = LEGACY_SOURCE_STATE_RE.exec(v.reasoning ?? "");
  return !m ? null : /waived/i.test(m[0]) ? "waived" : "suppressed";
}
const notLegacySourceState = sql`not (coalesce(${verdict.actor}, 'import:') like 'import:%' and coalesce(${verdict.reasoning}, '') ~* '^(suppressed in (ssc|fpr)|iq security policy waived)')`;
const currentHuman = (fid: typeof finding.id) => db.select({ one: verdict.id }).from(verdict)
  .where(and(eq(verdict.findingId, fid), eq(verdict.decidedBy, "human"), eq(verdict.superseded, false), notLegacySourceState));
const anyAgent = (fid: typeof finding.id) => db.select({ one: verdict.id }).from(verdict)
  .where(and(eq(verdict.findingId, fid), sql`${verdict.decidedBy} <> 'human'`));

/** An analyst decision recorded in this app (as opposed to an imported scanner audit label). */
export const isAnalystDecision = (v: { decidedBy: string; actor?: string | null }) =>
  v.decidedBy === "human" && !!v.actor?.startsWith("user:");

export interface FindingListFilter {
  findingClass?: string; severity?: string; limit?: number;
  /** Authorization scope: only these repositories ("all" = unrestricted). An empty list returns nothing. */
  repositoryIds?: string[] | "all";
  repositoryId?: string; review?: ReviewFilter; tool?: string; q?: string;
}

const reviewConditions = (r: ReviewFilter): SQL[] =>
  r === "open" ? [notExists(currentHuman(finding.id))]
  : r === "decided" ? [exists(currentHuman(finding.id))]
  : r === "unreviewed" ? [notExists(currentHuman(finding.id)), notExists(anyAgent(finding.id))]
  : [notExists(currentHuman(finding.id)), exists(anyAgent(finding.id))];

/** The queue's WHERE clause — shared by the list and the summary so their counts cannot drift.
 *  null = the caller can see no repository (empty scope): nothing matches. */
export function findingConditions(opts: FindingListFilter): SQL[] | null {
  const conds: SQL[] = [];
  if (Array.isArray(opts.repositoryIds)) {
    if (!opts.repositoryIds.length) return null;
    conds.push(inArray(finding.repositoryId, opts.repositoryIds));
  }
  if (opts.repositoryId) conds.push(eq(finding.repositoryId, opts.repositoryId));
  if (opts.findingClass) conds.push(eq(finding.findingClass, opts.findingClass as typeof finding.findingClass.enumValues[number]));
  if (opts.severity) conds.push(eq(finding.normalizedSeverity, opts.severity as typeof finding.normalizedSeverity.enumValues[number]));
  if (opts.review) conds.push(...reviewConditions(opts.review));
  if (opts.tool) conds.push(exists(db.select({ one: observation.id }).from(observation)
    .innerJoin(tool, eq(tool.id, observation.toolId)).where(and(eq(observation.findingId, finding.id), eq(tool.key, opts.tool)))));
  if (opts.q?.trim()) {
    const like = `%${opts.q.trim().replace(/[\\%_]/g, (c) => `\\${c}`)}%`;
    conds.push(sql`(${finding.title} ilike ${like} or coalesce(${finding.category}, '') ilike ${like} or coalesce(${finding.primaryLocation}->>'file', '') ilike ${like})`);
  }
  return conds;
}

const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;
const countWhere = async (conds: SQL[]) =>
  Number((await db.select({ n: count() }).from(finding).where(conds.length ? and(...conds) : undefined))[0]?.n ?? 0);

/**
 * Summary cards for the queue, computed in SQL over the caller's repositories only (the same
 * `findingConditions` as the list — never a global total filtered in the browser). Each breakdown
 * applies every active filter EXCEPT its own dimension, so a card's number is exactly what the queue
 * shows when that card is clicked: review cards ignore the review filter, severity cards the severity
 * filter; tool counts apply all filters and overlap (a finding reported by two tools counts for both).
 * Findings are one row per deduplicated hypothesis.
 */
export async function summarizeFindings(opts: FindingListFilter = {}) {
  const empty = {
    total: 0, byReview: { open: 0, unreviewed: 0, ai_assessed: 0, decided: 0 } as Record<ReviewFilter, number>,
    bySeverity: Object.fromEntries(SEVERITIES.map((s) => [s, 0])) as Record<string, number>,
    byTool: [] as { tool: string; findings: number }[], sourceSuppressed: 0,
  };
  const all = findingConditions(opts);
  if (all === null) return empty;
  const noReview = findingConditions({ ...opts, review: undefined })!;
  const noSeverity = findingConditions({ ...opts, severity: undefined })!;
  const byReview = { ...empty.byReview };
  for (const r of REVIEW_FILTERS) byReview[r] = await countWhere([...noReview, ...reviewConditions(r)]);
  const bySeverity = { ...empty.bySeverity };
  for (const r of await db.select({ s: finding.normalizedSeverity, n: count() }).from(finding)
    .where(noSeverity.length ? and(...noSeverity) : undefined).groupBy(finding.normalizedSeverity)) bySeverity[r.s] = Number(r.n);
  const tools = await db.select({ tool: tool.key, n: sql<number>`count(distinct ${finding.id})::int` }).from(finding)
    .innerJoin(observation, eq(observation.findingId, finding.id)).innerJoin(tool, eq(tool.id, observation.toolId))
    .where(all.length ? and(...all) : undefined).groupBy(tool.key).orderBy(tool.key);
  const sourceSuppressed = await countWhere([...all, exists(db.select({ one: observation.id }).from(observation)
    .where(and(eq(observation.findingId, finding.id),
      sql`(coalesce(${observation.sourceState}->>'suppressed', '') = 'true' or coalesce(${observation.sourceState}->>'waived', '') = 'true')`)))]);
  return { total: await countWhere(all), byReview, bySeverity, byTool: tools.map((t) => ({ tool: t.tool, findings: Number(t.n) })), sourceSuppressed };
}

/** Enriched finding list for the analyst queue (finding + repo + review state + contributing tools). */
export async function listFindings(opts: FindingListFilter = {}) {
  const conds = findingConditions(opts);
  if (conds === null) return [];
  const rows = await db.query.finding.findMany({
    where: conds.length ? and(...conds) : undefined,
    with: {
      repository: { columns: { pathWithNamespace: true, metadata: true } },
      verdicts: { columns: { outcome: true, decidedBy: true, superseded: true, actor: true, resolution: true, reasoning: true, createdAt: true }, orderBy: (v, { desc }) => [desc(v.createdAt)] },
      observations: { columns: { id: true, sourceState: true, observedAt: true }, with: { tool: { columns: { key: true } } } },
    },
    orderBy: [finding.normalizedSeverity, desc(finding.lastSeenAt)],
    limit: Math.min(opts.limit ?? 500, 2000),
  });
  return rows.map((f) => {
    const shown = currentVerdict(f.verdicts);
    const currentRow = f.verdicts.find((v) => v.decidedBy === "human" && !v.superseded);
    const legacy = currentRow ? legacySourceState(currentRow) : null;
    const human = legacy ? undefined : currentRow;
    const ai = f.verdicts.find((v) => v.decidedBy !== "human");
    const reviewStatus: ReviewStatus = human ? "decided" : ai ? "ai_assessed" : "unreviewed";
    return {
      id: f.id, title: f.title, findingClass: f.findingClass, severity: f.normalizedSeverity,
      cwe: f.primaryCwe, category: f.category, file: f.primaryLocation?.file ?? null, line: f.primaryLocation?.line ?? null,
      repositoryId: f.repositoryId, repository: f.repository?.pathWithNamespace ?? null,
      fixture: (f.repository?.metadata as Record<string, unknown> | null)?.fixture === true,
      verdict: shown?.outcome ?? null, decidedBy: shown?.decidedBy ?? null,
      reviewStatus,
      decision: human ? {
        outcome: human.outcome, resolution: human.resolution,
        origin: isAnalystDecision(human) ? "analyst" : "import",
      } : null,
      sourceState: summarizeSourceState(f.observations, legacy),
      aiOutcome: ai?.outcome ?? null,
      lastSeenAt: f.lastSeenAt,
      tools: [...new Set(f.observations.map((o) => o.tool?.key).filter(Boolean))],
    };
  });
}

/** Source-tool triage of a finding: the latest sighting per tool, plus a legacy suppression row. */
export function summarizeSourceState(
  obs: { sourceState?: ObservationSourceState | null; observedAt: Date | string; tool?: { key: string } | null }[],
  legacy: "suppressed" | "waived" | null,
) {
  const latest = new Map<string, ObservationSourceState | null | undefined>();
  for (const o of [...obs].sort((a, b) => +new Date(b.observedAt) - +new Date(a.observedAt))) {
    const k = o.tool?.key ?? "?";
    if (!latest.has(k)) latest.set(k, o.sourceState);
  }
  const states = [...latest.values()].filter(Boolean) as ObservationSourceState[];
  return {
    suppressed: states.some((s) => s.suppressed) || legacy === "suppressed",
    waived: states.some((s) => s.waived) || legacy === "waived",
    riskAccepted: states.some((s) => s.riskAccepted === true),
    legacy: !!legacy,
  };
}

/** Repositories (optionally scoped) with finding counts — the queue's repository picker. */
export async function listRepositories(scope: string[] | "all" = "all") {
  if (Array.isArray(scope) && !scope.length) return [];
  const rows = await db.select({
    id: repository.id, path: repository.pathWithNamespace, metadata: repository.metadata,
    // qualified on purpose: an interpolated column renders unqualified ("id") and would bind to finding.id
    findings: sql<number>`(select count(*)::int from finding f where f.repository_id = "repository"."id")`,
  }).from(repository).where(Array.isArray(scope) ? inArray(repository.id, scope) : undefined).orderBy(repository.pathWithNamespace);
  return rows.map((r) => ({ id: r.id, path: r.path, findings: Number(r.findings), fixture: (r.metadata as Record<string, unknown> | null)?.fixture === true }));
}

/** Every repository (id + path) — the authorization layer maps grants by path to ids. */
export function repositoryPaths() {
  return db.select({ id: repository.id, path: repository.pathWithNamespace }).from(repository);
}

/** The repository a finding belongs to (authorization check before any read/write of the finding). */
export async function findingRepository(findingId: string): Promise<{ id: string; path: string } | null> {
  const [r] = await db.select({ id: repository.id, path: repository.pathWithNamespace }).from(finding)
    .innerJoin(repository, eq(repository.id, finding.repositoryId)).where(eq(finding.id, findingId)).limit(1);
  return r ?? null;
}

// ─── analyst decisions ──────────────────────────────────────────────────────────

export type AnalystOutcome = "supported_tp" | "hardening" | "refuted_fp" | "inconclusive";
export type Resolution = typeof verdict.resolution.enumValues[number];
export const ANALYST_OUTCOMES: AnalystOutcome[] = ["supported_tp", "hardening", "refuted_fp", "inconclusive"];
export const RESOLUTIONS: Resolution[] = ["remediate", "accepted_risk", "deferred", "wont_fix"];

export class DecisionError extends Error {
  constructor(message: string, readonly status: 400 | 404 | 409 = 400) { super(message); }
}

export interface AnalystDecisionInput {
  findingId: string;
  /** Authenticated principal id — stored as `user:<id>`. */
  actorId: string;
  outcome: AnalystOutcome;
  resolution?: Resolution | null;
  rationale: string;
  evidence?: Array<{ file: string; line?: number; note?: string }>;
  /** The revision the analyst reviewed (scanned commit when known). */
  commitSha?: string | null;
  /** Optimistic concurrency: the current human verdict id the analyst saw (null = none). Omitted = no check. */
  expectedCurrentId?: string | null;
}

/** Validates an analyst decision; throws DecisionError(400). Pure. */
export function validateAnalystDecision(d: AnalystDecisionInput): void {
  if (!ANALYST_OUTCOMES.includes(d.outcome)) throw new DecisionError(`outcome must be one of ${ANALYST_OUTCOMES.join(", ")}`);
  if (!d.actorId?.trim()) throw new DecisionError("an authenticated analyst is required");
  const why = d.rationale?.trim() ?? "";
  if (!why) throw new DecisionError("a rationale is required");
  if (why.length > 8000) throw new DecisionError("rationale is limited to 8000 characters");
  const valid = d.outcome === "supported_tp" || d.outcome === "hardening";
  if (d.resolution != null) {
    if (!RESOLUTIONS.includes(d.resolution)) throw new DecisionError(`resolution must be one of ${RESOLUTIONS.join(", ")}`);
    if (!valid) throw new DecisionError("a resolution (remediate / accepted risk / deferred / won't fix) applies only to a valid finding — a false positive or an open investigation has none");
  }
  const ev = d.evidence ?? [];
  if (ev.length > 20) throw new DecisionError("at most 20 evidence references");
  for (const e of ev) {
    if (typeof e?.file !== "string" || !e.file.trim() || e.file.length > 500) throw new DecisionError("each evidence reference needs a file path (≤ 500 chars)");
    if (e.line != null && !(Number.isInteger(e.line) && e.line >= 1)) throw new DecisionError("evidence line must be a positive integer");
    if (e.note != null && (typeof e.note !== "string" || e.note.length > 500)) throw new DecisionError("evidence note is limited to 500 characters");
  }
  // same rule as every verdict (writeVerdict): a committed outcome cites evidence
  if (d.outcome !== "inconclusive" && !ev.length) throw new DecisionError("a valid / hardening / false-positive decision needs at least one evidence reference (file and line)");
  if (d.commitSha != null && d.commitSha !== "" && !/^[0-9a-f]{7,64}$/i.test(d.commitSha)) throw new DecisionError("commitSha must be a hex git SHA");
}

/** Record an analyst decision: supersedes the current human verdict (imported or analyst) in one
 *  transaction, keeps history, marks the finding triaged. Agent writes can never land over it
 *  (writeVerdict guard + verdict_one_human_uq), and scanner re-imports do not supersede it. */
export async function recordAnalystDecision(d: AnalystDecisionInput) {
  validateAnalystDecision(d);
  return db.transaction(async (tx) => {
    const [f] = await tx.select({ id: finding.id }).from(finding).where(eq(finding.id, d.findingId)).for("update");
    if (!f) throw new DecisionError("finding not found", 404);
    const [cur] = await tx.select({ id: verdict.id }).from(verdict)
      .where(and(eq(verdict.findingId, d.findingId), eq(verdict.decidedBy, "human"), eq(verdict.superseded, false))).limit(1);
    if (d.expectedCurrentId !== undefined && (cur?.id ?? null) !== d.expectedCurrentId) {
      throw new DecisionError("the human decision on this finding changed since you loaded it — reload and review the newer decision", 409);
    }
    if (cur) await tx.update(verdict).set({ superseded: true }).where(eq(verdict.id, cur.id));
    const [row] = await tx.insert(verdict).values({
      findingId: d.findingId, outcome: d.outcome, decidedBy: "human", actor: `user:${d.actorId}`,
      resolution: d.resolution ?? null, reasoning: d.rationale.trim(),
      evidence: (d.evidence ?? []).map((e) => ({ file: e.file.trim(), ...(e.line != null ? { line: e.line } : {}), ...(e.note ? { note: e.note } : {}) })),
      commitSha: d.commitSha || null, provenance: { origin: "analyst", supersedes: cur?.id ?? null },
    }).returning();
    await tx.update(finding).set({ lifecycleStatus: "triaged" }).where(eq(finding.id, d.findingId));
    return row!;
  });
}

/** The verdict to present for a finding (verdicts newest-first): a current human verdict always
 *  wins over any agent verdict, even a newer one; otherwise the newest non-superseded verdict. */
export function currentVerdict<V extends { decidedBy: string; superseded: boolean }>(verdictsNewestFirst: V[]): V | undefined {
  return verdictsNewestFirst.find((v) => v.decidedBy === "human" && !v.superseded)
    ?? verdictsNewestFirst.find((v) => !v.superseded);
}

/** A legacy human "FP" row that is really SOURCE SUPPRESSION / a policy waiver (pre-design rule imports:
 *  "Suppressed in SSC" / "Suppressed in FPR" / "IQ security policy waived") — not evidence the
 *  finding is false, and not on its own an accepted-risk decision. Excluded from FP ground truth.
 *  (Name kept: the evaluation code depends on it.) */
export function isAcceptedRiskLabel(reasoning: string | null | undefined): boolean {
  return /suppressed|waived/i.test(reasoning ?? "");
}
const notAcceptedRisk = sql`coalesce(${verdict.reasoning}, '') !~* '(suppressed|waived)'`;

// ─── experiment harness (Phase 1) ──────────────────────────────────────────────

export interface StrategyResultRow {
  batchLabel: string; findingId: string; strategy: string; repeat: number;
  config?: Record<string, unknown>; model?: Record<string, unknown>;
  outcome: "supported_tp" | "refuted_fp" | "inconclusive" | "pending" | "hardening";
  confidence?: number; reasoning?: string; citations?: unknown[]; signals?: Record<string, unknown>;
  transcriptRef?: string; latencyMs?: number; llmCalls?: number; tokens?: number; error?: string;
}

/** Idempotent per (batch, finding, strategy, repeat) — a re-run replaces the cell. */
export async function writeStrategyResult(row: StrategyResultRow): Promise<void> {
  await db.insert(strategyResult).values(row as any).onConflictDoUpdate({
    target: [strategyResult.batchLabel, strategyResult.findingId, strategyResult.strategy, strategyResult.repeat],
    set: {
      config: row.config ?? {}, model: row.model ?? {}, outcome: row.outcome,
      confidence: row.confidence, reasoning: row.reasoning, citations: (row.citations ?? []) as any,
      signals: row.signals ?? {}, transcriptRef: row.transcriptRef, latencyMs: row.latencyMs,
      llmCalls: row.llmCalls, tokens: row.tokens, error: row.error, createdAt: new Date(),
    },
  });
}

/** Ground-truth FP sample: SAST findings a human labelled "Not an Issue" (refuted_fp; accepted-risk excluded). */
export function sampleHumanFpFindings(opts: { limit: number; repositoryId?: string }) {
  const conds = [
    eq(finding.findingClass, "sast"),
    exists(db.select({ one: verdict.id }).from(verdict).where(and(
      eq(verdict.findingId, finding.id), eq(verdict.decidedBy, "human"), eq(verdict.outcome, "refuted_fp"),
      eq(verdict.superseded, false), notAcceptedRisk))),
  ];
  if (opts.repositoryId) conds.push(eq(finding.repositoryId, opts.repositoryId));
  return db.select({ id: finding.id, title: finding.title, severity: finding.normalizedSeverity })
    .from(finding).where(and(...conds)).orderBy(finding.id).limit(opts.limit);
}

/** Category-stratified FP sample: one known-FP finding per distinct category (diverse by type). */
export function sampleHumanFpStratified(opts: { limit: number; repositoryId?: string }) {
  const conds = [
    eq(finding.findingClass, "sast"),
    exists(db.select({ one: verdict.id }).from(verdict).where(and(
      eq(verdict.findingId, finding.id), eq(verdict.decidedBy, "human"), eq(verdict.outcome, "refuted_fp"),
      eq(verdict.superseded, false), notAcceptedRisk))),
  ];
  if (opts.repositoryId) conds.push(eq(finding.repositoryId, opts.repositoryId));
  return db.selectDistinctOn([finding.category], { id: finding.id, title: finding.title, severity: finding.normalizedSeverity })
    .from(finding).where(and(...conds)).orderBy(finding.category, finding.id).limit(opts.limit);
}

/** The real triage queue: SAST findings with NO verdict yet. */
export function openSastFindings(opts: { limit: number; repositoryId?: string }) {
  const conds = [
    eq(finding.findingClass, "sast"),
    notExists(db.select({ one: verdict.id }).from(verdict).where(eq(verdict.findingId, finding.id))),
  ];
  if (opts.repositoryId) conds.push(eq(finding.repositoryId, opts.repositoryId));
  return db.select({ id: finding.id, title: finding.title, severity: finding.normalizedSeverity })
    .from(finding).where(and(...conds)).orderBy(finding.id).limit(opts.limit);
}

/** Read back a batch's results (for the report). */
export function readBatch(batchLabel: string) {
  return db.select().from(strategyResult).where(eq(strategyResult.batchLabel, batchLabel));
}

/** Finding metadata (title/category/severity/location) for a set of ids — for the spot-check sheet. */
export async function findingsMeta(ids: string[]) {
  if (!ids.length) return new Map<string, { title: string; category: string | null; severity: string; file: string | null; line: number | null; cwe: string | null }>();
  const rows = await db.select({
    id: finding.id, title: finding.title, category: finding.category,
    severity: finding.normalizedSeverity, loc: finding.primaryLocation, cwe: finding.primaryCwe,
  }).from(finding);
  const set = new Set(ids);
  const m = new Map<string, { title: string; category: string | null; severity: string; file: string | null; line: number | null; cwe: string | null }>();
  for (const r of rows) if (set.has(r.id)) {
    const l = r.loc as any;
    m.set(r.id, { title: r.title, category: r.category, severity: r.severity, file: l?.file ?? null, line: l?.line ?? null, cwe: r.cwe });
  }
  return m;
}

/** Human ground-truth outcome per finding id (for scoring). Accepted-risk "FPs" (suppressed /
 *  waived) are NOT ground truth and are left out, so they never count as known-FP. */
export async function humanVerdictOutcomes(findingIds: string[]): Promise<Map<string, string>> {
  if (!findingIds.length) return new Map();
  const rows = await db.select({ fid: verdict.findingId, outcome: verdict.outcome, reasoning: verdict.reasoning })
    .from(verdict).where(and(eq(verdict.decidedBy, "human"), eq(verdict.superseded, false)));
  const set = new Set(findingIds);
  const m = new Map<string, string>();
  for (const r of rows) {
    if (!set.has(r.fid)) continue;
    if (r.outcome === "refuted_fp" && isAcceptedRiskLabel(r.reasoning)) continue;
    m.set(r.fid, r.outcome);
  }
  return m;
}

/** Simple counts for a dashboard/summary ("class/severity" → n), limited to `scope` (repository ids). */
export async function summary(scope: string[] | "all" = "all") {
  if (Array.isArray(scope) && !scope.length) return {};
  const byClassSev = await db
    .select({ cls: finding.findingClass, sev: finding.normalizedSeverity })
    .from(finding).where(Array.isArray(scope) ? inArray(finding.repositoryId, scope) : undefined);
  const counts: Record<string, number> = {};
  for (const r of byClassSev) counts[`${r.cls}/${r.sev}`] = (counts[`${r.cls}/${r.sev}`] ?? 0) + 1;
  return counts;
}

// ─── ground truth (evaluation only) ────────────────────────────────────────────

export type GtLabel = typeof groundTruthLabel.label.enumValues[number];
export type GtRole = typeof groundTruthLabel.role.enumValues[number];

/** Record one reviewer's label (re-import by the same reviewer replaces it). */
export async function upsertGroundTruthLabel(row: {
  findingId: string; reviewer: string; role: GtRole; label: GtLabel;
  scaValidity?: string; rationale?: string; commitSha?: string; blind?: boolean;
  evidence?: Array<{ file: string; line?: number; note?: string }>;
}) {
  const [r] = await db.insert(groundTruthLabel).values(row).onConflictDoUpdate({
    target: [groundTruthLabel.findingId, groundTruthLabel.reviewer],
    set: { role: row.role, label: row.label, scaValidity: row.scaValidity, rationale: row.rationale,
      commitSha: row.commitSha, blind: row.blind ?? true, evidence: row.evidence ?? [], reviewedAt: new Date() },
  }).returning();
  return r;
}

export function listGroundTruth() {
  return db.select().from(groundTruthLabel);
}

export async function logEvalRun(row: { batchLabel: string; split: string; purpose?: string; summary?: Record<string, unknown> }) {
  await db.insert(groundTruthEvalLog).values(row);
}

export function listEvalRuns() {
  return db.select().from(groundTruthEvalLog);
}

/** What a reviewer needs to label a finding BLIND: identity, location, revision — no agent output. */
export async function reviewSheetRows(ids: string[]) {
  if (!ids.length) return [];
  const rows = await db.query.finding.findMany({
    where: inArray(finding.id, ids),
    with: {
      repository: { columns: { pathWithNamespace: true } },
      observations: { columns: { observedAt: true }, with: { scan: { columns: { commitSha: true, branch: true } }, tool: { columns: { key: true } } } },
    },
  });
  return rows.map((f) => {
    const latest = f.observations.slice().sort((a, b) => +new Date(b.observedAt) - +new Date(a.observedAt));
    return {
      findingId: f.id, repo: f.repository?.pathWithNamespace ?? "", repositoryId: f.repositoryId,
      findingClass: f.findingClass, category: f.category ?? f.title, cwe: f.primaryCwe ?? "",
      severity: f.normalizedSeverity, file: f.primaryLocation?.file ?? "", line: f.primaryLocation?.line ?? null,
      purl: f.primaryLocation?.purl ?? "", tools: [...new Set(f.observations.map((o) => o.tool?.key).filter(Boolean))].join(" "),
      commitSha: latest.map((o) => o.scan?.commitSha).find(Boolean) ?? "", branch: latest[0]?.scan?.branch ?? "",
    };
  });
}

/** A reproducible pseudo-random sample of the open triage queue (any class), keyed by `seed`, so
 *  the TP candidate pool is not limited to what agents already flag. */
export async function randomOpenFindings(opts: { limit: number; seed: string }) {
  const res = await db.execute(sql`
    select f.id from finding f
    where not exists (select 1 from verdict v where v.finding_id = f.id and v.decided_by = 'human' and v.superseded = false)
    order by md5(f.id::text || ${opts.seed}) limit ${opts.limit}`);
  const rows = (res as unknown as { rows?: any[] }).rows ?? (res as unknown as any[]);
  return rows.map((r) => r.id as string);
}

// ─── evaluation corpora (benchmark tooling; never production) ─────────────────────────────────

/** Name of the database `db` is connected to — benchmark commands refuse to run outside an `_eval` DB. */
export async function currentDatabaseName(): Promise<string> {
  const res = await db.execute(sql`select current_database() as name`);
  const rows = (res as unknown as { rows?: any[] }).rows ?? (res as unknown as any[]);
  return String(rows[0]?.name ?? "");
}

/** Merge keys into a repository's metadata (e.g. a local-corpus source mapping). Returns the repo id. */
export async function patchRepositoryMetadata(pathWithNamespace: string, patch: Record<string, unknown>): Promise<string | null> {
  const [r] = await db.select({ id: repository.id, metadata: repository.metadata }).from(repository)
    .where(eq(repository.pathWithNamespace, pathWithNamespace)).limit(1);
  if (!r) return null;
  await db.update(repository).set({ metadata: { ...(r.metadata ?? {}), ...patch }, updatedAt: new Date() }).where(eq(repository.id, r.id));
  return r.id;
}

/** Every finding of one repository with what ground-truth mapping needs (location, CWE, rule). */
export async function findingsOfRepository(pathWithNamespace: string) {
  return db.select({
    id: finding.id, title: finding.title, category: finding.category, cwe: finding.primaryCwe,
    severity: finding.normalizedSeverity, location: finding.primaryLocation,
  }).from(finding).innerJoin(repository, eq(repository.id, finding.repositoryId))
    .where(eq(repository.pathWithNamespace, pathWithNamespace));
}
