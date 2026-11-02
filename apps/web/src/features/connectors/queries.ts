import { queryOptions } from "@tanstack/react-query";
import { api, unwrap } from "@/shared/api/client";
import { qk } from "@/shared/api/keys";

export const catalogQuery = queryOptions({
  queryKey: qk.connectors.catalog,
  queryFn: () => unwrap(api.api.connectors.catalog.get()),
  staleTime: 5 * 60_000,
});
export const connectorsQuery = queryOptions({ queryKey: qk.connectors.all, queryFn: () => unwrap(api.api.connectors.get()) });
export const connectorQuery = (id: string) =>
  queryOptions({ queryKey: qk.connectors.detail(id), queryFn: () => unwrap(api.api.connectors({ id }).get()) });

export type CatalogEntry = Awaited<ReturnType<NonNullable<typeof catalogQuery.queryFn>>>["definitions"][number];
export type FieldDef = CatalogEntry["fields"][number];
