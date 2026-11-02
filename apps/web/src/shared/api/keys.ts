/**
 * Query-key factory — the single map from server resources to cache keys. Live events invalidate
 * by these prefixes (shared/api/live.ts), so every list/detail stays fresh without polling.
 */
export const qk = {
  session: ["session"] as const,
  meta: ["meta"] as const,
  dashboard: (part: string, ...args: unknown[]) => ["dashboard", part, ...args] as const,
  hypotheses: {
    all: ["hypotheses"] as const,
    list: (search: unknown) => ["hypotheses", "list", search] as const,
    facets: (search: unknown) => ["hypotheses", "facets", search] as const,
    activity: (id: string) => ["hypotheses", "activity", id] as const,
  },
  finding: {
    all: ["finding"] as const,
    detail: (id: string) => ["finding", id] as const,
    source: (id: string) => ["finding", id, "source"] as const,
    jobs: (id: string) => ["finding", id, "jobs"] as const,
  },
  runs: {
    all: ["runs"] as const,
    list: (status?: string) => ["runs", "list", status ?? "all"] as const,
    detail: (id: string) => ["runs", id] as const,
    jobs: (id: string, status?: string) => ["runs", id, "jobs", status ?? "all"] as const,
    plan: (body: unknown) => ["runs", "plan", body] as const,
    compare: (a: string, b: string) => ["runs", "compare", a, b] as const,
  },
  transcript: (jobId: string) => ["transcript", jobId] as const,
  strategies: { all: ["strategies"] as const, detail: (key: string) => ["strategies", key] as const },
  playbooks: { all: ["playbooks"] as const },
  connectors: {
    all: ["connectors"] as const,
    catalog: ["connectors", "catalog"] as const,
    detail: (id: string) => ["connectors", id] as const,
  },
  review: { all: ["review"] as const, queue: (kind: string) => ["review", kind] as const },
  disposition: { policy: ["disposition", "policy"] as const },
  settings: ["settings"] as const,
  audit: ["audit"] as const,
  repositories: ["repositories"] as const,
};
