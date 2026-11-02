import { queryOptions } from "@tanstack/react-query";
import { api, unwrap } from "@/shared/api/client";
import { qk } from "@/shared/api/keys";

const d = api.api.dashboard;
export const dashboardOverview = queryOptions({ queryKey: qk.dashboard("overview"), queryFn: () => unwrap(d.overview.get()) });
export const dashboardTimeseries = (days: number) =>
  queryOptions({ queryKey: qk.dashboard("timeseries", days), queryFn: () => unwrap(d.timeseries.get({ query: { days } })) });
export const dashboardBenchmarks = queryOptions({
  queryKey: qk.dashboard("benchmarks"),
  queryFn: () => unwrap(d.benchmarks.get()),
  staleTime: 60_000,
});
export const dashboardDisposition = queryOptions({ queryKey: qk.dashboard("disposition"), queryFn: () => unwrap(d.disposition.get()) });
export const dashboardRepos = queryOptions({ queryKey: qk.dashboard("repositories"), queryFn: () => unwrap(d.repositories.get()) });
export const dashboardStrategies = queryOptions({
  queryKey: qk.dashboard("strategies"),
  queryFn: () => unwrap(d.strategies.get({ query: {} })),
});
export const dashboardAgreement = queryOptions({ queryKey: qk.dashboard("agreement"), queryFn: () => unwrap(d.agreement.get()) });
export const dashboardActivity = queryOptions({
  queryKey: qk.dashboard("activity"),
  queryFn: () => unwrap(d.activity.get({ query: { limit: 30 } })),
});

export type Overview = Awaited<ReturnType<NonNullable<typeof dashboardOverview.queryFn>>>;
export type Benchmarks = Awaited<ReturnType<NonNullable<typeof dashboardBenchmarks.queryFn>>>;
