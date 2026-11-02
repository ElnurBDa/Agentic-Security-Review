import { queryOptions, useQuery } from "@tanstack/react-query";
import { api, unwrap } from "@/shared/api/client";
import { qk } from "@/shared/api/keys";

export const sessionQuery = queryOptions({ queryKey: qk.session, queryFn: () => unwrap(api.auth.session.get()), staleTime: 60_000 });
export const metaQuery = queryOptions({ queryKey: qk.meta, queryFn: () => unwrap(api.api.meta.get()), staleTime: 30_000 });

export const useSession = () => useQuery(sessionQuery);
export const useMeta = () => useQuery(metaQuery);

/** Role checks for the UI (the server enforces them regardless). */
export function useCan() {
  const { data } = useMeta();
  return { analyze: !!data?.principal.canAnalyze, admin: !!data?.principal.canAdmin };
}
