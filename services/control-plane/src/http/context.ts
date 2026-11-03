/**
 * Shared HTTP building blocks for every control-plane module: an authenticated route group
 * (principal derived per request, CSRF enforced on cookie writes), role / repository guards with
 * the same semantics and error shapes as the analyst API (services/ingestion/src/index.ts).
 */
import { Elysia } from "elysia";
import {
  authenticate, canAccessRepo, csrfViolation, CSRF_HEADER, hasRole, repoScope,
  type AuthConfig, type Principal, type Role,
} from "@agentic-security-review/ingestion/auth";
import { findingRepository, repositoryPaths } from "@agentic-security-review/ingestion/queries";

export type SetStatus = { status?: number | string };
export interface ApiError { error: string; detail?: unknown }

export const deny = (set: SetStatus, status: number, error: string, detail?: unknown): ApiError => {
  set.status = status;
  return detail === undefined ? { error } : { error, detail };
};

/** null = allowed; otherwise the error body (status already set). */
export function guard(p: Principal | null, set: SetStatus, role: Role): ApiError | null {
  if (!p) return deny(set, 401, "authentication required");
  if (!hasRole(p, role)) return deny(set, 403, `role "${role}" required`);
  return null;
}

/** Repository ids the principal may see ("all" for a "*" grant). */
export async function scopeOf(p: Principal): Promise<string[] | "all"> {
  return repoScope(p, await repositoryPaths());
}

/** 404 if absent, 403 if outside the principal's repositories, null if allowed. */
export async function findingGuard(p: Principal, id: string, set: SetStatus): Promise<ApiError | null> {
  if (!/^[0-9a-f-]{36}$/i.test(id)) return deny(set, 404, "not found");
  const repo = await findingRepository(id);
  if (!repo) return deny(set, 404, "not found");
  if (!canAccessRepo(p, repo.path)) return deny(set, 403, "no access to this repository");
  return null;
}

export const actorOf = (p: Principal) => `user:${p.id}`;
export const isUuid = (s: string) => /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(s);

/**
 * The auth plugin every module uses: derives `principal` (Bearer token or session cookie) and refuses
 * cookie-authenticated writes without the CSRF header. `as: "scoped"` applies both to the module that
 * `.use()`s it — each module keeps its own literal prefix, so Eden can type every route.
 *
 *   new Elysia({ prefix: "/api/x" }).use(withAuth(auth)).get("/", ({ principal }) => …)
 */
export function withAuth(auth: AuthConfig) {
  return new Elysia()
    .derive({ as: "scoped" }, ({ headers }) => ({ principal: authenticate(auth, headers.authorization, headers.cookie) }))
    .onBeforeHandle({ as: "scoped" }, ({ request, principal, headers, set }) => {
      if (csrfViolation(request.method, principal, headers)) {
        set.status = 403;
        return { error: `missing ${CSRF_HEADER} header on a cookie-authenticated request` };
      }
    });
}
