/**
 * GET /api/events — Server-Sent Events. Each event carries identifiers only; delivery is filtered
 * by the viewer's repository scope (re-read every minute, so a revoked grant stops delivery). The
 * first message is `resync` so a (re)connecting client refetches whatever it shows.
 */
import { Elysia } from "elysia";
import type { AuthConfig, Principal } from "@agentic-security-review/ingestion/auth";
import type { LiveEvent } from "@agentic-security-review/domain";
import { guard, scopeOf, withAuth } from "../http/context.ts";
import type { EventBus } from "./bus.ts";

const enc = new TextEncoder();
const frame = (event: string, data: unknown, id?: number) =>
  enc.encode(`${id !== undefined ? `id: ${id}\n` : ""}event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);

export function visibleTo(scope: string[] | "all", e: LiveEvent): boolean {
  return !e.repositoryId || scope === "all" || scope.includes(e.repositoryId);
}

export function eventStream(bus: EventBus, p: Principal, o: { heartbeatMs?: number; rescopeMs?: number } = {}): ReadableStream<Uint8Array> {
  let unsubscribe = () => {};
  let timers: ReturnType<typeof setInterval>[] = [];
  let seq = 0;
  return new ReadableStream<Uint8Array>({
    async start(controller) {
      let scope = await scopeOf(p);
      const send = (bytes: Uint8Array) => { try { controller.enqueue(bytes); } catch { cleanup(); } };
      const cleanup = () => { unsubscribe(); timers.forEach(clearInterval); timers = []; };
      send(enc.encode("retry: 3000\n\n"));
      send(frame("resync", { at: new Date().toISOString() }, seq++));
      unsubscribe = bus.subscribe((e) => { if (visibleTo(scope, e)) send(frame(e.topic, e, seq++)); });
      timers.push(setInterval(() => send(enc.encode(`: keep-alive ${Date.now()}\n\n`)), o.heartbeatMs ?? 20_000));
      timers.push(setInterval(async () => { try { scope = await scopeOf(p); } catch { /* keep the last scope */ } }, o.rescopeMs ?? 60_000));
    },
    cancel() { unsubscribe(); timers.forEach(clearInterval); timers = []; },
  });
}

export function eventRoutes(auth: AuthConfig, bus: EventBus) {
  return new Elysia({ prefix: "/api" }).use(withAuth(auth)).get("/events", ({ principal, set }) => {
    const g = guard(principal, set, "viewer"); if (g) return g;
    return new Response(eventStream(bus, principal!), {
      headers: {
        "content-type": "text/event-stream; charset=utf-8", "cache-control": "no-cache, no-transform",
        connection: "keep-alive", "x-accel-buffering": "no",
      },
    });
  }, { detail: { tags: ["live"], summary: "Live events (SSE): ids only, scoped to your repositories" } });
}
