/**
 * Live-event fan-out (design rule). Postgres triggers NOTIFY "asast_events" with ids only (migration
 * 0009); each control-plane process LISTENs once and hands every event to its in-memory
 * subscribers (SSE connections). On PGlite (tests / single-process dev) the same channel is read
 * through PGlite's own listen(); a LocalEventBus is available for unit tests.
 */
import postgres from "postgres";
import type { LiveEvent } from "@agentic-security-review/domain";
import { db } from "@agentic-security-review/ingestion/db";

export type Listener = (e: LiveEvent) => void;

export interface EventBus {
  subscribe(fn: Listener): () => void;
  /** In-process publish (tests; the database is the normal source). */
  publish(e: LiveEvent): void;
  start(): Promise<void>;
  stop(): Promise<void>;
  readonly subscribers: number;
}

export const CHANNEL = "asast_events";

abstract class BaseBus implements EventBus {
  private listeners = new Set<Listener>();
  subscribe(fn: Listener) { this.listeners.add(fn); return () => { this.listeners.delete(fn); }; }
  publish(e: LiveEvent) { for (const l of this.listeners) { try { l(e); } catch { /* a broken subscriber never breaks the bus */ } } }
  protected deliver(payload: string) {
    try { this.publish(JSON.parse(payload) as LiveEvent); } catch { /* malformed payload: ignore */ }
  }
  get subscribers() { return this.listeners.size; }
  abstract start(): Promise<void>;
  abstract stop(): Promise<void>;
}

export class LocalEventBus extends BaseBus {
  async start() {}
  async stop() {}
}

/** LISTEN on a dedicated connection (postgres-js reconnects and re-listens on its own). */
export class PgEventBus extends BaseBus {
  private sql: postgres.Sql | null = null;
  constructor(private url: string) { super(); }
  async start() {
    this.sql = postgres(this.url, { max: 1, onnotice: () => {} });
    await this.sql.listen(CHANNEL, (payload) => this.deliver(payload));
  }
  async stop() { await this.sql?.end({ timeout: 2 }); this.sql = null; }
}

/** PGlite: listen through the in-process client behind drizzle. */
export class PgliteEventBus extends BaseBus {
  private unlisten: (() => Promise<void>) | null = null;
  async start() {
    const client = (db as unknown as { $client?: { listen?: (ch: string, cb: (p: string) => void) => Promise<() => Promise<void>> } }).$client;
    if (client?.listen) this.unlisten = await client.listen(CHANNEL, (p) => this.deliver(p));
  }
  async stop() { await this.unlisten?.(); this.unlisten = null; }
}

export function makeEventBus(databaseUrl: string): EventBus {
  if (databaseUrl.startsWith("postgres")) return new PgEventBus(databaseUrl);
  if (databaseUrl.startsWith("pglite:")) return new PgliteEventBus();
  return new LocalEventBus();
}
