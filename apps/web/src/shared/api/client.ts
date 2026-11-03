/**
 * The typed API client. Types come straight from the control-plane Elysia app (Eden Treaty) — a
 * renamed field or a changed response is a compile error here, not a runtime surprise. Feature code
 * calls `unwrap(api…)`, which throws ApiError for TanStack Query on any non-2xx.
 *
 * Cookie sessions + the CSRF header the server requires on cookie-authenticated writes.
 */

import type { App } from "@agentic-security-review/control-plane";
import { treaty } from "@elysiajs/eden";

const origin = typeof window !== "undefined" ? window.location.origin : "http://localhost";

export const api = treaty<App>(origin, {
  // keep responses JSON-faithful: timestamps stay ISO strings (formatters accept string | Date)
  parseDate: false,
  fetch: { credentials: "same-origin" },
  headers: { "x-asast-csrf": "1" },
});

export class ApiError extends Error {
  constructor(
    message: string,
    readonly status: number,
    readonly detail?: unknown,
  ) {
    super(message);
  }
  get isAuth() {
    return this.status === 401;
  }
  get isForbidden() {
    return this.status === 403;
  }
}

type ErrorBody = { error: string; detail?: unknown };
type Ok<T> = Exclude<T, ErrorBody>;

/** Resolve an Eden call to its success body, or throw an ApiError with the server's message. */
export async function unwrap<R extends { data: unknown; error: unknown; status: number }>(
  p: Promise<R>,
): Promise<Ok<NonNullable<R["data"]>>> {
  let r: R;
  try {
    r = await p;
  } catch (e) {
    throw new ApiError(e instanceof Error ? e.message : "network error", 0);
  }
  if (r.error) {
    const v = (r.error as { value?: unknown; status?: number }).value as Partial<ErrorBody> | string | undefined;
    const msg = typeof v === "string" ? v : (v?.error ?? `request failed (HTTP ${r.status})`);
    throw new ApiError(msg, r.status, typeof v === "object" ? v?.detail : undefined);
  }
  return r.data as Ok<NonNullable<R["data"]>>;
}

export const errorMessage = (e: unknown) => (e instanceof Error ? e.message : String(e));
