import { infiniteQueryOptions, queryOptions } from "@tanstack/react-query";
import { api, unwrap } from "@/shared/api/client";
import { qk } from "@/shared/api/keys";
import { type HbSearch, toApiQuery } from "./search";

export const PAGE = 100;

export const hypothesesInfinite = (s: HbSearch) =>
  infiniteQueryOptions({
    queryKey: qk.hypotheses.list(s),
    initialPageParam: 0,
    queryFn: ({ pageParam }) => unwrap(api.api.hypotheses.get({ query: { ...toApiQuery(s), offset: pageParam, limit: PAGE } as never })),
    getNextPageParam: (last) => (last.offset + last.items.length < last.total ? last.offset + last.items.length : undefined),
  });

export const hypothesisFacets = (s: HbSearch) =>
  queryOptions({
    queryKey: qk.hypotheses.facets(s),
    queryFn: () => unwrap(api.api.hypotheses.facets.get({ query: toApiQuery(s) as never })),
    placeholderData: (prev) => prev,
  });

export type HypothesisRow = Awaited<ReturnType<NonNullable<ReturnType<typeof hypothesesInfinite>["queryFn"]>>>["items"][number];
export type Facets = Awaited<ReturnType<NonNullable<ReturnType<typeof hypothesisFacets>["queryFn"]>>>;
