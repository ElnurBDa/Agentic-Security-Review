import { queryOptions } from "@tanstack/react-query";
import { api, unwrap } from "@/shared/api/client";
import { qk } from "@/shared/api/keys";

export const runsQuery = (status?: string) =>
  queryOptions({ queryKey: qk.runs.list(status), queryFn: () => unwrap(api.api.runs.get({ query: { status, limit: 100 } })) });
export const runQuery = (id: string) => queryOptions({ queryKey: qk.runs.detail(id), queryFn: () => unwrap(api.api.runs({ id }).get()) });
export const runJobsQuery = (id: string, status?: string) =>
  queryOptions({
    queryKey: qk.runs.jobs(id, status),
    queryFn: () => unwrap(api.api.runs({ id }).jobs.get({ query: { status, limit: 500 } })),
  });
export const playbooksQuery = queryOptions({
  queryKey: qk.playbooks.all,
  queryFn: () => unwrap(api.api.playbooks.get()),
  staleTime: 60_000,
});
export const strategiesQuery = queryOptions({
  queryKey: qk.strategies.all,
  queryFn: () => unwrap(api.api.strategies.get()),
  staleTime: 30_000,
});
export const repositoriesQuery = queryOptions({
  queryKey: qk.repositories,
  queryFn: () => unwrap(api.api.repositories.get()),
  staleTime: 60_000,
});

export type RunListItem = Awaited<ReturnType<NonNullable<ReturnType<typeof runsQuery>["queryFn"]>>>[number];
export type RunDetail = Awaited<ReturnType<NonNullable<ReturnType<typeof runQuery>["queryFn"]>>>;
export type Totals = RunDetail["totals"];
export type Catalog = Awaited<ReturnType<NonNullable<typeof strategiesQuery.queryFn>>>;
export type Plan = {
  route: { playbookKey: string | null; playbookName: string | null; strategy: string | null };
  model: { requested: string; executed: string; substituted: boolean; reason: string | null };
  findings: number;
  byStrategy: { strategy: string; count: number; calls: number; tokens: number; ms: number; ruleLabels: string[] }[];
  estimate: { calls: number; tokens: number; serialMs: number; wallMs: number; workers: number };
  skipped: { decided: number; activeJob: number; outOfScope: number; overCap: number };
};
