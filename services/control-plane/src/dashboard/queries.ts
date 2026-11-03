/**
 * Dashboard aggregates — every query is scoped to the caller's repositories and computed in SQL
 * (no client-side totals). The benchmark section reads snapshots (archive + live) so the report's
 * numbers and every new experiment sit on one leaderboard.
 */
import { desc, sql, type SQL } from "drizzle-orm";
import { db, schema } from "@agentic-security-review/ingestion/db";
import { summarizeFindings } from "@agentic-security-review/ingestion/queries";

async function rows<T>(q: SQL): Promise<T[]> {
  const r = await db.execute(q);
  return ((r as unknown as { rows?: T[] }).rows ?? (r as unknown as T[]));
}
const inScope = (col: SQL, scope: string[] | "all") =>
  scope === "all" ? sql`true` : scope.length ? sql`${col} in ${scope}` : sql`false`;
const num = (v: unknown) => Number(v ?? 0);

export async function overview(scope: string[] | "all") {
  const summary = await summarizeFindings({ repositoryIds: scope });
  const [jobs] = await rows<{ queued: number; running: number; done24: number; tokens24: number; tokens7d: number; avg_ms: number; failed24: number }>(sql`
    select count(*) filter (where status = 'queued')::int as queued, count(*) filter (where status = 'running')::int as running,
      count(*) filter (where status = 'succeeded' and finished_at > now() - interval '24 hours')::int as done24,
      count(*) filter (where status in ('failed','interrupted') and finished_at > now() - interval '24 hours')::int as failed24,
      coalesce(sum((usage->>'tokens')::numeric) filter (where finished_at > now() - interval '24 hours'), 0)::bigint as tokens24,
      coalesce(sum((usage->>'tokens')::numeric) filter (where finished_at > now() - interval '7 days'), 0)::bigint as tokens7d,
      coalesce(avg((usage->>'ms')::numeric) filter (where status = 'succeeded' and finished_at > now() - interval '7 days'), 0)::int as avg_ms
    from analysis_job where ${inScope(sql`repository_id`, scope)}`);
  const byClass = await rows<{ cls: string; n: number }>(sql`select finding_class as cls, count(*)::int as n from finding where ${inScope(sql`repository_id`, scope)} group by 1 order by 2 desc`);
  const verdicts24 = await rows<{ outcome: string; n: number }>(sql`
    select v.outcome, count(*)::int as n from verdict v join finding f on f.id = v.finding_id
    where v.decided_by <> 'human' and v.created_at > now() - interval '24 hours' and ${inScope(sql`f.repository_id`, scope)} group by 1`);
  const [runs] = await rows<{ active: number; total: number }>(sql`select count(*) filter (where status in ('queued','running'))::int as active, count(*)::int as total from validation_run`);
  const [disp] = await rows<{ awaiting: number; review: number }>(sql`
    select count(*) filter (where state = 'awaiting_approval')::int as awaiting, count(*) filter (where state = 'queued_review')::int as review
    from disposition_action where ${inScope(sql`repository_id`, scope)}`);
  const connectors = await rows<{ status: string; n: number }>(sql`select status, count(*)::int as n from connector group by 1`);
  const processed = summary.total ? Math.round(100 * (summary.total - summary.byReview.unreviewed) / summary.total) : 0;
  return {
    findings: summary, byClass: byClass.map((r) => ({ cls: r.cls, n: num(r.n) })), processedPct: processed,
    jobs: { queued: num(jobs?.queued), running: num(jobs?.running), done24h: num(jobs?.done24), failed24h: num(jobs?.failed24), tokens24h: num(jobs?.tokens24), tokens7d: num(jobs?.tokens7d), avgMs: num(jobs?.avg_ms) },
    verdicts24h: Object.fromEntries(verdicts24.map((r) => [r.outcome, num(r.n)])),
    runs: { active: num(runs?.active), total: num(runs?.total) },
    review: { awaitingApproval: num(disp?.awaiting), humanReview: num(disp?.review) },
    connectors: Object.fromEntries(connectors.map((r) => [r.status, num(r.n)])),
  };
}

export async function timeseries(scope: string[] | "all", days = 30) {
  const d = Math.min(Math.max(days, 7), 180);
  const series = await rows<{ day: string; tp: number; fp: number; hardening: number; inconclusive: number; held: number; human: number; ingested: number; jobs: number; tokens: number }>(sql`
    with days as (select generate_series(date_trunc('day', now()) - (${d - 1} * interval '1 day'), date_trunc('day', now()), interval '1 day') as day),
    v as (
      select date_trunc('day', v.created_at) as day, v.outcome, v.decided_by from verdict v join finding f on f.id = v.finding_id
      where v.created_at > now() - (${d} * interval '1 day') and ${inScope(sql`f.repository_id`, scope)}
    ),
    j as (
      select date_trunc('day', finished_at) as day, count(*) as jobs, coalesce(sum((usage->>'tokens')::numeric), 0) as tokens from analysis_job
      where finished_at > now() - (${d} * interval '1 day') and status = 'succeeded' and ${inScope(sql`repository_id`, scope)} group by 1
    ),
    fi as (
      select date_trunc('day', first_seen_at) as day, count(*) as n from finding
      where first_seen_at > now() - (${d} * interval '1 day') and ${inScope(sql`repository_id`, scope)} group by 1
    )
    select to_char(days.day, 'YYYY-MM-DD') as day,
      (select count(*) from v where v.day = days.day and v.decided_by <> 'human' and v.outcome = 'supported_tp')::int as tp,
      (select count(*) from v where v.day = days.day and v.decided_by <> 'human' and v.outcome = 'refuted_fp')::int as fp,
      (select count(*) from v where v.day = days.day and v.decided_by <> 'human' and v.outcome = 'hardening')::int as hardening,
      (select count(*) from v where v.day = days.day and v.decided_by <> 'human' and v.outcome = 'inconclusive')::int as inconclusive,
      (select count(*) from v where v.day = days.day and v.decided_by <> 'human' and v.outcome = 'pending')::int as held,
      (select count(*) from v where v.day = days.day and v.decided_by = 'human')::int as human,
      coalesce((select n from fi where fi.day = days.day), 0)::int as ingested,
      coalesce((select jobs from j where j.day = days.day), 0)::int as jobs,
      coalesce((select tokens from j where j.day = days.day), 0)::bigint as tokens
    from days order by days.day`);
  return series.map((r) => ({ day: r.day, tp: num(r.tp), fp: num(r.fp), hardening: num(r.hardening), inconclusive: num(r.inconclusive), held: num(r.held), human: num(r.human), ingested: num(r.ingested), jobs: num(r.jobs), tokens: num(r.tokens) }));
}

export async function benchmarks() {
  const snaps = await db.select().from(schema.benchmarkSnapshot).orderBy(desc(schema.benchmarkSnapshot.capturedAt));
  return snaps.map((s) => ({ label: s.label, model: s.model, source: s.source, runId: s.runId, findings: s.findings, cells: s.cells, knownFp: s.knownFp, metrics: s.metrics, agreement: s.agreement, extras: s.extras, capturedAt: s.capturedAt }));
}

export async function dispositionFunnel(scope: string[] | "all") {
  const byState = await rows<{ state: string; n: number }>(sql`select state, count(*)::int as n from disposition_action where ${inScope(sql`repository_id`, scope)} group by 1`);
  const byAction = await rows<{ requested: string; effective: string; n: number }>(sql`select requested, effective, count(*)::int as n from disposition_action where ${inScope(sql`repository_id`, scope)} group by 1, 2`);
  const bySource = await rows<{ source: string; n: number }>(sql`select source, count(*)::int as n from disposition_action where ${inScope(sql`repository_id`, scope)} group by 1`);
  const rails = await rows<{ rail: string; n: number }>(sql`select r->>'rail' as rail, count(*)::int as n from disposition_action, jsonb_array_elements(rails) r where ${inScope(sql`repository_id`, scope)} group by 1 order by 2 desc`);
  return {
    byState: Object.fromEntries(byState.map((r) => [r.state, num(r.n)])),
    byAction: byAction.map((r) => ({ requested: r.requested, effective: r.effective, n: num(r.n) })),
    bySource: Object.fromEntries(bySource.map((r) => [r.source, num(r.n)])),
    rails: rails.map((r) => ({ rail: r.rail, n: num(r.n) })),
  };
}

export async function repositoryMatrix(scope: string[] | "all") {
  const r = await rows<Record<string, unknown>>(sql`
    with cur as (
      select f.id, f.repository_id, f.normalized_severity as sev,
        exists (select 1 from verdict h where h.finding_id = f.id and h.decided_by = 'human' and h.superseded = false
          and not (coalesce(h.actor, 'import:') like 'import:%' and coalesce(h.reasoning, '') ~* '^(suppressed in (ssc|fpr)|iq security policy waived)')) as decided,
        (select a.outcome from verdict a where a.finding_id = f.id and a.decided_by <> 'human' order by a.created_at desc limit 1) as ai
      from finding f where ${inScope(sql`f.repository_id`, scope)}
    )
    select r.id, r.path_with_namespace as path, (r.metadata->>'fixture') = 'true' as fixture,
      count(cur.id)::int as total,
      count(*) filter (where sev = 'critical')::int as critical, count(*) filter (where sev = 'high')::int as high,
      count(*) filter (where sev = 'medium')::int as medium, count(*) filter (where sev in ('low','info'))::int as low,
      count(*) filter (where not decided)::int as open,
      count(*) filter (where ai is not null)::int as assessed,
      count(*) filter (where ai = 'supported_tp' and not decided)::int as tp_open,
      count(*) filter (where ai = 'refuted_fp')::int as fp,
      count(*) filter (where ai is null and not decided)::int as unprocessed
    from cur join repository r on r.id = cur.repository_id group by r.id, r.path_with_namespace, r.metadata order by tp_open desc, critical desc, total desc`);
  return r.map((x) => Object.fromEntries(Object.entries(x).map(([k, v]) => [k, typeof v === "string" || typeof v === "boolean" ? v : num(v)])));
}

export async function liveStrategies(scope: string[] | "all", days = 30) {
  const r = await rows<{ strategy: string; model: string; n: number; tp: number; fp: number; hardening: number; inconclusive: number; avg_tokens: number; avg_ms: number; failed: number }>(sql`
    select config->>'strategy' as strategy, config->>'model' as model, count(*)::int as n,
      count(*) filter (where result->>'outcome' = 'supported_tp')::int as tp, count(*) filter (where result->>'outcome' = 'refuted_fp')::int as fp,
      count(*) filter (where result->>'outcome' = 'hardening')::int as hardening, count(*) filter (where result->>'outcome' = 'inconclusive')::int as inconclusive,
      count(*) filter (where status in ('failed','interrupted'))::int as failed,
      coalesce(avg((usage->>'tokens')::numeric), 0)::int as avg_tokens, coalesce(avg((usage->>'ms')::numeric), 0)::int as avg_ms
    from analysis_job where finished_at > now() - (${days} * interval '1 day') and ${inScope(sql`repository_id`, scope)}
    group by 1, 2 order by 3 desc`);
  return r.map((x) => ({ strategy: x.strategy, model: x.model, n: num(x.n), tp: num(x.tp), fp: num(x.fp), hardening: num(x.hardening), inconclusive: num(x.inconclusive), failed: num(x.failed), avgTokens: num(x.avg_tokens), avgMs: num(x.avg_ms) }));
}

/** Latest AI verdict vs the current human decision on the same finding (where both exist). */
export async function agentHumanAgreement(scope: string[] | "all") {
  const r = await rows<{ ai: string; human: string; origin: string; n: number }>(sql`
    select a.outcome as ai, h.outcome as human, case when h.actor like 'user:%' then 'analyst' else 'import' end as origin, count(*)::int as n
    from finding f
    join lateral (select outcome from verdict where finding_id = f.id and decided_by <> 'human' order by created_at desc limit 1) a on true
    join lateral (select outcome, actor from verdict where finding_id = f.id and decided_by = 'human' and superseded = false order by created_at desc limit 1) h on true
    where ${inScope(sql`f.repository_id`, scope)} group by 1, 2, 3`);
  const total = r.reduce((a, x) => a + num(x.n), 0);
  const agree = r.filter((x) => x.ai === x.human).reduce((a, x) => a + num(x.n), 0);
  return { total, agreementPct: total ? Math.round(100 * agree / total) : null, cells: r.map((x) => ({ ai: x.ai, human: x.human, origin: x.origin, n: num(x.n) })) };
}

export async function activity(scope: string[] | "all", limit = 40) {
  const r = await rows<{ kind: string; id: string; at: string; title: string; detail: string | null; status: string | null; ref: string | null }>(sql`
    (select 'verdict' as kind, j.id::text as id, j.finished_at as at, f.title, j.config->>'strategy' as detail, j.result->>'outcome' as status, f.id::text as ref
      from analysis_job j join finding f on f.id = j.finding_id where j.status = 'succeeded' and ${inScope(sql`j.repository_id`, scope)} order by j.finished_at desc nulls last limit ${limit})
    union all
    (select 'decision', v.id::text, v.created_at, f.title, v.actor, v.outcome::text, f.id::text
      from verdict v join finding f on f.id = v.finding_id where v.decided_by = 'human' and v.actor like 'user:%' and ${inScope(sql`f.repository_id`, scope)} order by v.created_at desc limit ${limit})
    union all
    (select 'disposition', d.id::text, d.updated_at, f.title, d.effective, d.state::text, f.id::text
      from disposition_action d join finding f on f.id = d.finding_id where ${inScope(sql`d.repository_id`, scope)} order by d.updated_at desc limit ${limit})
    union all
    (select 'sync', s.id::text, coalesce(s.finished_at, s.created_at), c.name, s.trigger, s.status::text, c.id::text
      from sync_run s join connector c on c.id = s.connector_id order by s.created_at desc limit ${Math.ceil(limit / 2)})
    union all
    (select 'run', r.id::text, coalesce(r.finished_at, r.started_at, r.created_at), r.name, r.mode::text, r.status::text, r.id::text from validation_run r order by r.created_at desc limit ${Math.ceil(limit / 2)})
    order by at desc nulls last limit ${limit}`);
  return r;
}
