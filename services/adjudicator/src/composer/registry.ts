/**
 * Runtime registration of composed strategies into the strategy registry — the seam that lets the
 * frozen runner (`adjudicateFinding` → `getStrategy(key)`) execute a `graph:<id>` key WITHOUT any
 * change to a frozen path (design rule, public evaluation contract).
 *
 * How: `strategies/index.ts` exports its registry object and `getStrategy` reads it at call time,
 * so a composed strategy can be added to that object from here. The guarantees this module keeps,
 * pinned by test/composer.test.ts:
 *   · only "graph:"-prefixed keys can be registered or removed — a built-in can never be replaced;
 *   · built-in entries are never touched (same object identity before/after);
 *   · `ALL_KEYS` / `listStrategies()` are computed at import and stay built-in only, so
 *     `experiment --strategies all` and the OWASP batches never pick up a composed strategy.
 * When the freeze lifts, replace this with a first-class `registerStrategy` hook in the registry.
 */
import { GRAPH_STRATEGY_PREFIX } from "@agentic-security-review/domain";
import { ALL_KEYS, STRATEGIES } from "../strategies/index.ts";
import type { Strategy } from "../core/types.ts";
import { compileGraph, type ComposedDefinition } from "./compile.ts";

const registry = STRATEGIES as unknown as Record<string, Strategy>;
const BUILTIN = new Set<string>(ALL_KEYS);

function assertComposedKey(key: string) {
  if (!key.startsWith(GRAPH_STRATEGY_PREFIX) || BUILTIN.has(key)) throw new Error(`refusing to register "${key}": only "${GRAPH_STRATEGY_PREFIX}" keys may be registered at runtime`);
}

/** Compile and register (or replace) a composed strategy. Returns the compiled strategy. */
export function registerComposedStrategy(def: ComposedDefinition): Strategy {
  assertComposedKey(def.key);
  const s = compileGraph(def);
  registry[def.key] = s;
  return s;
}

export function unregisterComposedStrategy(key: string): boolean {
  assertComposedKey(key);
  return delete registry[key];
}

/** Keys of the composed strategies currently registered in this process. */
export function registeredComposedKeys(): string[] {
  return Object.keys(registry).filter((k) => k.startsWith(GRAPH_STRATEGY_PREFIX));
}

/** Replace the whole composed set (e.g. after loading the production strategies from the database). */
export function syncComposedStrategies(defs: ComposedDefinition[]): { registered: string[]; removed: string[]; failed: { key: string; error: string }[] } {
  const want = new Set(defs.map((d) => d.key));
  const removed = registeredComposedKeys().filter((k) => !want.has(k));
  for (const k of removed) unregisterComposedStrategy(k);
  const registered: string[] = [], failed: { key: string; error: string }[] = [];
  for (const d of defs) {
    try { registerComposedStrategy(d); registered.push(d.key); }
    catch (e) { failed.push({ key: d.key, error: e instanceof Error ? e.message : String(e) }); }
  }
  return { registered, removed, failed };
}
