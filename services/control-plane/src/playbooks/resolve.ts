/**
 * Playbooks (design rule): which strategy + model adjudicates which hypothesis. Ordered rules, first match
 * wins, then the fallback. Pure — no I/O — so the run planner, the preview endpoint and the tests
 * share one implementation.
 */
import { canAccessRepo } from "@agentic-security-review/ingestion/auth";
import type { FindingClass, Severity } from "@agentic-security-review/domain";

export interface RouteTarget { strategy: string; model?: string }

export interface PlaybookRule extends RouteTarget {
  id: string;
  label?: string;
  when: {
    classes?: FindingClass[];
    severities?: Severity[];
    /** Case-insensitive substring match on the category. */
    categories?: string[];
    tools?: string[];
    /** Repository grants ("*", exact path, "group/*"). */
    repos?: string[];
  };
}

export interface PlaybookSpec {
  rules: PlaybookRule[];
  fallback: RouteTarget;
}

export interface RoutableFinding {
  findingClass: string;
  severity: string;
  category?: string | null;
  tools?: string[];
  repository?: string | null;
}

export interface ResolvedRoute extends RouteTarget { ruleId: string | null; label: string }

export function ruleMatches(r: PlaybookRule, f: RoutableFinding): boolean {
  const w = r.when;
  if (w.classes?.length && !w.classes.includes(f.findingClass as FindingClass)) return false;
  if (w.severities?.length && !w.severities.includes(f.severity as Severity)) return false;
  if (w.categories?.length && !w.categories.some((c) => (f.category ?? "").toLowerCase().includes(c.toLowerCase()))) return false;
  if (w.tools?.length && !w.tools.some((t) => f.tools?.includes(t))) return false;
  if (w.repos?.length && !canAccessRepo({ id: "_", name: "_", roles: [], repos: w.repos, mode: "tokens" }, f.repository ?? "")) return false;
  return true;
}

export function resolveRoute(pb: PlaybookSpec, f: RoutableFinding): ResolvedRoute {
  for (const r of pb.rules) if (ruleMatches(r, f)) return { strategy: r.strategy, model: r.model, ruleId: r.id, label: r.label ?? r.id };
  return { ...pb.fallback, ruleId: null, label: "fallback" };
}

/** Initial playbook: bounded source validation with conservative human-review gates. */
export const DEFAULT_PLAYBOOK: PlaybookSpec & { key: string; name: string; description: string } = {
  key: "default-playbook",
  name: "Smart routing (recommended)",
  description: "Sends each finding to the right depth of analysis: dependency findings to the SCA validator, critical and high-severity findings to a multi-model judge panel, and everything else to the standard tiered check.",
  rules: [
    { id: "sca", label: "Dependencies → SCA validation", when: { classes: ["sca"] }, strategy: "sca-validity", model: "gpt-oss-120b" },
    { id: "high-stakes", label: "Critical & high severity → judge panel", when: { severities: ["critical", "high"] }, strategy: "e1-panel", model: "gpt-oss-120b" },
  ],
  fallback: { strategy: "c1-tiered", model: "gpt-oss-120b" },
};

export const ALTERNATIVE_PLAYBOOKS: (PlaybookSpec & { key: string; name: string; description: string })[] = [
  { key: "single-c1", name: "Standard check — every finding", description: "A tiered filter and debate workflow for each finding.", rules: [{ id: "sca", label: "Dependencies → SCA validation", when: { classes: ["sca"] }, strategy: "sca-validity", model: "gpt-oss-120b" }], fallback: { strategy: "c1-tiered", model: "gpt-oss-120b" } },
  { key: "single-now", name: "Single conservative pass — every finding", description: "A blind-neutral validation workflow for every finding.", rules: [{ id: "sca", label: "Dependencies → SCA validation", when: { classes: ["sca"] }, strategy: "sca-validity", model: "gpt-oss-120b" }], fallback: { strategy: "now-blind-neutral", model: "gpt-oss-120b" } },
  { key: "cheap-filter", name: "Quick triage (cheapest)", description: "One cheap pass per finding — a single model call each. Use to sort through a large backlog fast.", rules: [], fallback: { strategy: "b0-single", model: "gpt-oss-120b" } },
];
