/**
 * Live updates: one EventSource per tab on /api/events. Events carry ids only; each topic maps to
 * the query prefixes it invalidates (refetching only what is on screen). Bursts are coalesced so a
 * 500-job run does not trigger 500 refetches. The connection state drives the shell's live dot.
 */

import type { EventTopic } from "@agentic-security-review/domain";
import { useQueryClient } from "@tanstack/react-query";
import { createContext, type ReactNode, useContext, useEffect, useRef, useState } from "react";

export type LiveState = "connecting" | "live" | "offline";
const Ctx = createContext<{ state: LiveState; lastEventAt: number | null }>({ state: "connecting", lastEventAt: null });

const INVALIDATES: Record<EventTopic, readonly string[]> = {
  job: ["runs", "dashboard", "hypotheses", "finding"],
  run: ["runs", "dashboard"],
  verdict: ["hypotheses", "finding", "dashboard", "review"],
  finding: ["hypotheses", "dashboard", "connectors"],
  connector: ["connectors", "dashboard"],
  sync: ["connectors"],
  disposition: ["review", "dashboard", "disposition", "hypotheses"],
  strategy: ["strategies"],
  setting: ["meta", "disposition", "settings"],
};
const TOPICS = Object.keys(INVALIDATES) as EventTopic[];

export function LiveEventsProvider({ children, enabled }: { children: ReactNode; enabled: boolean }) {
  const qc = useQueryClient();
  const [state, setState] = useState<LiveState>("connecting");
  const [lastEventAt, setLast] = useState<number | null>(null);
  const pending = useRef(new Set<string>());
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    if (!enabled || typeof EventSource === "undefined") return;
    const flush = () => {
      timer.current = null;
      for (const prefix of pending.current) void qc.invalidateQueries({ queryKey: [prefix] });
      pending.current.clear();
    };
    const queue = (prefixes: readonly string[]) => {
      for (const p of prefixes) pending.current.add(p);
      if (!timer.current) timer.current = setTimeout(flush, 600);
    };
    const es = new EventSource("/api/events");
    es.onopen = () => setState("live");
    es.onerror = () => setState(es.readyState === EventSource.CLOSED ? "offline" : "connecting");
    es.addEventListener("resync", () => {
      setState("live");
      queue(["hypotheses", "runs", "dashboard", "review", "connectors", "strategies"]);
    });
    for (const t of TOPICS) {
      es.addEventListener(t, () => {
        setLast(Date.now());
        queue(INVALIDATES[t]);
      });
    }
    return () => {
      es.close();
      if (timer.current) clearTimeout(timer.current);
    };
  }, [enabled, qc]);

  return <Ctx.Provider value={{ state: enabled ? state : "offline", lastEventAt }}>{children}</Ctx.Provider>;
}

export const useLive = () => useContext(Ctx);
