/**
 * Hand-off of a scope from another page (Hypothesis Base selection, a finding page) to the new-run
 * wizard. In memory on purpose: hundreds of ids do not belong in a URL, and a reload should not
 * silently re-submit a stale selection.
 */
import type { HbSearch } from "@/features/hypotheses/search";

export type ScopeHandoff = { kind: "ids"; ids: string[]; label: string } | { kind: "filter"; filter: HbSearch; count: number };
let pending: ScopeHandoff | null = null;

export function handOffScope(s: ScopeHandoff) {
  pending = s;
}
export function takeScope(): ScopeHandoff | null {
  const s = pending;
  pending = null;
  return s;
}
export function peekScope(): ScopeHandoff | null {
  return pending;
}
