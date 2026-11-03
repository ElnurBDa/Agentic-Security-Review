/**
 * Hypothesis Base browsing: server-side filtering, sorting and paging over the caller's
 * repositories, plus facet counts where each facet applies every active filter EXCEPT its own
 * dimension (the same contract as the analyst summary cards — a facet's number is what the list
 * shows when you click it). Review states reuse the analyst queue's definitions (findingConditions).
 */
import { and, asc, count, desc, eq, exists, inArray, notExists, sql, type SQL } from "drizzle-orm";
import { db, schema } from "@agentic-security-review/ingestion/db";
import { currentVerdict, findingConditions, legacySourceState, summarizeSourceState, type ReviewFilter } from "@agentic-security-review/ingestion/queries";

const { finding, observation, tool, verdict, codeFlow, analysisJob, repository } = schema;

export interface HypothesisFilter {
  repositoryIds: string[] | "all";       // authorization scope
  repos?: string[];
  severities?: string[];
  classes?: string[];
  tools?: string[];
  categories?: string[];
  cwes?: string[];
  review?: ReviewFilter;
  q?: string;
  hasTrace?: boolean;
  suppressed?: boolean;
}

export type SortKey = "severity" | "lastSeen" | "firstSeen" | "title";

function conditions(f: HypothesisFilter, omit?: keyof HypothesisFilter): SQL[] | null {
  const base = findingConditions({ repositoryIds: f.repositoryIds, review: omit === "review" ? undefined : f.review, q: f.q });
  if (base === null) return null;
  const c = [...base];
  if (omit !== "repos" && f.repos?.length) c.push(inArray(finding.repositoryId, f.repos));
  if (omit !== "severities" && f.severities?.length) c.push(inArray(finding.normalizedSeverity, f.severities as never[]));
  if (omit !== "classes" && f.classes?.length) c.push(inArray(finding.findingClass, f.classes as never[]));
  if (omit !== "categories" && f.categories?.length) c.push(inArray(finding.category, f.categories));
  if (omit !== "cwes" && f.cwes?.length) c.push(inArray(finding.primaryCwe, f.cwes));
  if (omit !== "tools" && f.tools?.length) c.push(exists(db.select({ one: observation.id }).from(observation)
    .innerJoin(tool, eq(tool.id, observation.toolId)).where(and(eq(observation.findingId, finding.id), inArray(tool.key, f.tools)))));
  if (f.hasTrace !== undefined) {
    const traced = exists(db.select({ one: codeFlow.id }).from(codeFlow).innerJoin(observation, eq(observation.id, codeFlow.observationId)).where(eq(observation.findingId, finding.id)));
    c.push(f.hasTrace ? traced : notExists(db.select({ one: codeFlow.id }).from(codeFlow).innerJoin(observation, eq(observation.id, codeFlow.observationId)).where(eq(observation.findingId, finding.id))));
  }
  if (f.suppressed !== undefined) {
    const sup = exists(db.select({ one: observation.id }).from(observation).where(and(eq(observation.findingId, finding.id),
      sql`(coalesce(${observation.sourceState}->>'suppressed','') = 'true' or coalesce(${observation.sourceState}->>'waived','') = 'true')`)));
    c.push(f.suppressed ? sup : sql`not ${sup}`);
  }
  return c;
}

const ORDER: Record<SortKey, SQL[]> = {
  severity: [sql`${finding.normalizedSeverity} asc`, sql`${finding.lastSeenAt} desc`, sql`${finding.id} asc`],
  lastSeen: [sql`${finding.lastSeenAt} desc`, sql`${finding.id} asc`],
  firstSeen: [sql`${finding.firstSeenAt} desc`, sql`${finding.id} asc`],
  title: [sql`${finding.title} asc`, sql`${finding.id} asc`],
};

export async function listHypotheses(f: HypothesisFilter, o: { sort?: SortKey; offset?: number; limit?: number }) {
  const conds = conditions(f);
  const limit = Math.min(Math.max(o.limit ?? 50, 1), 200), offset = Math.max(o.offset ?? 0, 0);
  if (conds === null) return { items: [], total: 0, offset, limit };
  const where = conds.length ? and(...conds) : undefined;
  const [{ n }] = (await db.select({ n: count() }).from(finding).where(where)) as [{ n: number }];
  const page = await db.select({ id: finding.id }).from(finding).where(where).orderBy(...ORDER[o.sort ?? "severity"]).limit(limit).offset(offset);
  if (!page.length) return { items: [], total: Number(n), offset, limit };
  const ids = page.map((p) => p.id);
  const rows = await db.query.finding.findMany({
    where: inArray(finding.id, ids),
    with: {
      repository: { columns: { pathWithNamespace: true, metadata: true } },
      verdicts: { columns: { outcome: true, decidedBy: true, superseded: true, actor: true, resolution: true, reasoning: true, confidence: true, createdAt: true }, orderBy: (v, { desc }) => [desc(v.createdAt)] },
      observations: { columns: { id: true, sourceState: true, observedAt: true }, with: { tool: { columns: { key: true } }, codeFlows: { columns: { nodes: true } } } },
    },
  });
  const active = await db.select({ findingId: analysisJob.findingId, status: analysisJob.status, runId: analysisJob.runId }).from(analysisJob)
    .where(and(inArray(analysisJob.findingId, ids), inArray(analysisJob.status, ["queued", "running"])));
  const activeBy = new Map(active.map((a) => [a.findingId, a]));
  const byId = new Map(rows.map((r) => [r.id, r]));
  const items = ids.map((id) => byId.get(id)!).filter(Boolean).map((r) => {
    const currentRow = r.verdicts.find((v) => v.decidedBy === "human" && !v.superseded);
    const legacy = currentRow ? legacySourceState(currentRow) : null;
    const human = legacy ? undefined : currentRow;
    const ai = r.verdicts.find((v) => v.decidedBy !== "human");
    const shown = currentVerdict(r.verdicts);
    return {
      id: r.id, title: r.title, findingClass: r.findingClass, severity: r.normalizedSeverity, cwe: r.primaryCwe, category: r.category,
      file: r.primaryLocation?.file ?? r.primaryLocation?.purl ?? null, line: r.primaryLocation?.line ?? null,
      packageName: r.primaryLocation?.packageName ?? null,
      repositoryId: r.repositoryId, repository: r.repository?.pathWithNamespace ?? null,
      fixture: (r.repository?.metadata as Record<string, unknown> | null)?.fixture === true,
      reviewStatus: human ? "decided" as const : ai ? "ai_assessed" as const : "unreviewed" as const,
      ai: ai ? { outcome: ai.outcome, confidence: ai.confidence, at: ai.createdAt } : null,
      decision: human ? { outcome: human.outcome, resolution: human.resolution, origin: human.actor?.startsWith("user:") ? "analyst" : "import" } : null,
      verdict: shown?.outcome ?? null,
      sourceState: summarizeSourceState(r.observations, legacy),
      tools: [...new Set(r.observations.map((o) => o.tool?.key).filter(Boolean))] as string[],
      sightings: r.observations.length,
      traceSteps: Math.max(0, ...r.observations.flatMap((o) => o.codeFlows.map((c) => (c.nodes as unknown[]).length))),
      activeJob: activeBy.get(r.id) ?? null,
      firstSeenAt: r.firstSeenAt, lastSeenAt: r.lastSeenAt,
    };
  });
  return { items, total: Number(n), offset, limit };
}
export type HypothesisRow = Awaited<ReturnType<typeof listHypotheses>>["items"][number];

async function groupCount(f: HypothesisFilter, omit: keyof HypothesisFilter, col: SQL, top?: number) {
  const conds = conditions(f, omit);
  if (conds === null) return [];
  const q = db.select({ value: sql<string>`${col}`, n: count() }).from(finding).where(conds.length ? and(...conds) : undefined)
    .groupBy(col).orderBy(desc(count()));
  const rows = top ? await q.limit(top) : await q;
  return rows.filter((r) => r.value !== null).map((r) => ({ value: String(r.value), count: Number(r.n) }));
}

export async function hypothesisFacets(f: HypothesisFilter) {
  const reviewCounts = async () => {
    const out: Record<string, number> = {};
    for (const r of ["unreviewed", "ai_assessed", "decided", "open"] as const) {
      const conds = conditions({ ...f, review: r });
      out[r] = conds === null ? 0 : Number(((await db.select({ n: count() }).from(finding).where(conds.length ? and(...conds) : undefined)) as [{ n: number }])[0].n);
    }
    return out;
  };
  const toolFacet = async () => {
    const conds = conditions(f, "tools");
    if (conds === null) return [];
    const rows = await db.select({ value: tool.key, n: sql<number>`count(distinct ${finding.id})::int` }).from(finding)
      .innerJoin(observation, eq(observation.findingId, finding.id)).innerJoin(tool, eq(tool.id, observation.toolId))
      .where(conds.length ? and(...conds) : undefined).groupBy(tool.key).orderBy(desc(sql`count(distinct ${finding.id})`));
    return rows.map((r) => ({ value: r.value, count: Number(r.n) }));
  };
  const repoFacet = async () => {
    const conds = conditions(f, "repos");
    if (conds === null) return [];
    const rows = await db.select({ value: finding.repositoryId, label: repository.pathWithNamespace, n: count() }).from(finding)
      .innerJoin(repository, eq(repository.id, finding.repositoryId)).where(conds.length ? and(...conds) : undefined)
      .groupBy(finding.repositoryId, repository.pathWithNamespace).orderBy(asc(repository.pathWithNamespace));
    return rows.map((r) => ({ value: r.value, label: r.label, count: Number(r.n) }));
  };
  const [severity, findingClass, category, cwe, tools, repos, review] = await Promise.all([
    groupCount(f, "severities", sql`${finding.normalizedSeverity}`),
    groupCount(f, "classes", sql`${finding.findingClass}`),
    groupCount(f, "categories", sql`${finding.category}`, 40),
    groupCount(f, "cwes", sql`${finding.primaryCwe}`, 40),
    toolFacet(), repoFacet(), reviewCounts(),
  ]);
  return { severity, findingClass, category, cwe, tools, repos, review };
}

/** Finding ids matching a filter (for "validate everything that matches"), capped. */
export async function matchingIds(f: HypothesisFilter, cap = 5000): Promise<string[]> {
  const conds = conditions(f);
  if (conds === null) return [];
  const rows = await db.select({ id: finding.id }).from(finding).where(conds.length ? and(...conds) : undefined).orderBy(...ORDER.severity).limit(cap);
  return rows.map((r) => r.id);
}

/** Everything that happened to one hypothesis beyond the workspace: jobs, runs, dispositions. */
export async function hypothesisActivity(findingId: string) {
  const jobs = await db.select({
    id: analysisJob.id, status: analysisJob.status, stage: analysisJob.stage, runId: analysisJob.runId, config: analysisJob.config,
    result: analysisJob.result, usage: analysisJob.usage, createdAt: analysisJob.createdAt, finishedAt: analysisJob.finishedAt, requestedBy: analysisJob.requestedBy,
  }).from(analysisJob).where(eq(analysisJob.findingId, findingId)).orderBy(desc(analysisJob.createdAt)).limit(50);
  const dispositions = await db.select().from(schema.dispositionAction).where(eq(schema.dispositionAction.findingId, findingId)).orderBy(desc(schema.dispositionAction.createdAt)).limit(50);
  const verdicts = await db.select({ id: verdict.id, outcome: verdict.outcome, decidedBy: verdict.decidedBy, confidence: verdict.confidence, createdAt: verdict.createdAt, actor: verdict.actor })
    .from(verdict).where(eq(verdict.findingId, findingId)).orderBy(desc(verdict.createdAt));
  const safeJobs = jobs.map(({ result, ...j }) => {
    const { transcriptRef, ...rest } = (result ?? {}) as Record<string, unknown>;
    return { ...j, result: { ...rest, transcriptStored: typeof transcriptRef === "string" } };
  });
  return { jobs: safeJobs, dispositions, verdicts };
}
