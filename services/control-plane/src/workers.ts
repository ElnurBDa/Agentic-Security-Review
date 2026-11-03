/**
 * Background work in the control-plane process: N analysis workers (the adjudicator's durable job
 * worker, unchanged), the connector sync worker + scheduler, and the run coordinator. Every loop is
 * claim-based, so the same image can run as API-only (WORKERS=off) and as dedicated worker replicas.
 */
import { hostname } from "node:os";
import { randomUUID } from "node:crypto";
import { and, eq, gte } from "drizzle-orm";
import { db, schema } from "@agentic-security-review/ingestion/db";
import { isGraphStrategyKey } from "@agentic-security-review/domain";
import { enablePaidExecution, executeAssessment, startWorker, type Executor } from "@agentic-security-review/adjudicator/jobs";
import { registeredComposedKeys } from "@agentic-security-review/adjudicator/composer";
import { installSpendGuard } from "@agentic-security-review/adjudicator/spend-guard";
import type { ControlPlaneConfig } from "./config.ts";
import type { EventBus } from "./events/bus.ts";
import type { SecretStore } from "./secrets/store.ts";
import { claimSync, enqueueSync, executeSync, recoverExpiredSyncs } from "./connectors/service.ts";
import { cronMatches } from "./connectors/cron.ts";
import { startCoordinator } from "./runs/coordinator.ts";
import { syncComposed } from "./strategies/service.ts";

/** Composed strategies are registered lazily too: a job may reference one created after start-up. */
const executeWithComposed: Executor = async (job, ctl) => {
  const key = String((job.config as { strategy?: string }).strategy ?? "");
  if (isGraphStrategyKey(key) && !registeredComposedKeys().includes(key)) await syncComposed();
  return executeAssessment(job, ctl);
};

function startSyncWorker(secrets: SecretStore, log: (m: string) => void, pollMs: number) {
  const workerId = `${hostname()}:${process.pid}:sync:${randomUUID().slice(0, 6)}`;
  let stopped = false;
  const loop = async () => {
    while (!stopped) {
      try {
        await recoverExpiredSyncs();
        const run = await claimSync(workerId, 60_000);
        if (!run) { await new Promise((r) => setTimeout(r, pollMs * 2)); continue; }
        const done = await executeSync(run, secrets, { leaseMs: 60_000, workerId });
        log(`sync ${run.id} (${run.trigger}) → ${done.status}${done.error ? `: ${done.error}` : ""}`);
      } catch (e) { log(`sync worker: ${e instanceof Error ? e.message : e}`); await new Promise((r) => setTimeout(r, pollMs * 4)); }
    }
  };
  void loop();
  return () => { stopped = true; };
}

/** Once a minute: enqueue a sync for every enabled connector whose cron matches (deduped by enqueueSync). */
function startScheduler(log: (m: string) => void) {
  let last = "";
  const timer = setInterval(async () => {
    const now = new Date();
    const minute = now.toISOString().slice(0, 16);
    if (minute === last) return;
    last = minute;
    try {
      const due = (await db.select().from(schema.connector).where(eq(schema.connector.enabled, true))).filter((c) => c.schedule && cronMatches(c.schedule, now));
      for (const c of due) {
        const recent = await db.select({ id: schema.syncRun.id }).from(schema.syncRun)
          .where(and(eq(schema.syncRun.connectorId, c.id), eq(schema.syncRun.trigger, "schedule"), gte(schema.syncRun.createdAt, new Date(now.getTime() - 55_000)))).limit(1);
        if (!recent.length) { await enqueueSync(c.id, "schedule", "scheduler"); log(`scheduled sync of ${c.name}`); }
      }
    } catch (e) { log(`scheduler: ${e instanceof Error ? e.message : e}`); }
  }, 15_000);
  return () => clearInterval(timer);
}

export async function startWorkers(cfg: ControlPlaneConfig, secrets: SecretStore, bus: EventBus) {
  const log = (m: string) => console.log(`[control-plane] ${m}`);
  const stops: (() => void | Promise<void>)[] = [];

  if (cfg.paid.enabled) {
    const guard = installSpendGuard({ cap: cfg.paid.tokenCeiling!, matchPrefix: cfg.paid.gatewayPrefix, ledger: `./data/spend/control-plane-${process.pid}.jsonl` });
    enablePaidExecution({ cap: cfg.paid.tokenCeiling!, state: () => ({ ...guard.state }) });
    stops.push(() => guard.uninstall());
    log(`paid providers ON — process spend guard ceiling ${cfg.paid.tokenCeiling} tokens`);
  }

  const reg = await syncComposed();
  if (reg.registered.length || reg.failed.length) log(`composed strategies: ${reg.registered.length} registered${reg.failed.length ? `, ${reg.failed.length} failed` : ""}`);
  stops.push(bus.subscribe((e) => { if (e.topic === "strategy") void syncComposed().catch(() => {}); }));

  for (let i = 0; i < cfg.workers.analysis; i++) {
    const w = startWorker({ pollMs: cfg.workers.pollMs, execute: executeWithComposed, log: (m) => log(`analysis#${i} ${m}`) });
    stops.push(() => w.stop(30_000));
  }
  if (cfg.workers.sync) stops.push(startSyncWorker(secrets, log, cfg.workers.pollMs));
  if (cfg.workers.scheduler) stops.push(startScheduler(log));
  if (cfg.workers.coordinator) stops.push(startCoordinator(secrets, { log }));
  log(`workers: analysis×${cfg.workers.analysis}${cfg.workers.sync ? " · sync" : ""}${cfg.workers.scheduler ? " · scheduler" : ""}${cfg.workers.coordinator ? " · coordinator" : ""}`);
  return async () => { for (const s of stops.reverse()) await s(); };
}
