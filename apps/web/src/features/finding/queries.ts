import { queryOptions } from "@tanstack/react-query";
import { api, unwrap } from "@/shared/api/client";
import { qk } from "@/shared/api/keys";

export const workspaceQuery = (id: string) =>
  queryOptions({ queryKey: qk.finding.detail(id), queryFn: () => unwrap(api.api.findings({ id }).get()) });
export const sourceQuery = (id: string) =>
  queryOptions({
    queryKey: qk.finding.source(id),
    queryFn: () => unwrap(api.api.findings({ id }).source.get()),
    staleTime: 5 * 60_000,
    retry: false,
  });
export const activityQuery = (id: string) =>
  queryOptions({ queryKey: qk.hypotheses.activity(id), queryFn: () => unwrap(api.api.hypotheses({ id }).activity.get()) });

export type Workspace = Awaited<ReturnType<NonNullable<ReturnType<typeof workspaceQuery>["queryFn"]>>>;
export type SourceEvidence = Awaited<ReturnType<NonNullable<ReturnType<typeof sourceQuery>["queryFn"]>>>;
