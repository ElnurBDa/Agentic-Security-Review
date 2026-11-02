/**
 * Identity + repository authorization for the API (there was none before the analyst workflow).
 *
 * Three modes, chosen explicitly — the server refuses to start without one (fail closed):
 *   AUTH_MODE=tokens  bearer tokens; ANALYST_TOKENS_FILE = JSON list of principals holding only the
 *                     SHA-256 of each token, the repositories they may see and their roles. With
 *                     SESSION_SECRET set, a browser may exchange a token for a session cookie.
 *   AUTH_MODE=oidc    single sign-on (GitLab OIDC, design rule): the control plane runs the code flow and
 *                     issues a signed session cookie whose roles/repos derive from GitLab groups.
 *                     ANALYST_TOKENS_FILE stays optional for CI ingest / API tokens.
 *   AUTH_MODE=dev     LOCAL PROTOTYPE ONLY: every request is the principal "dev-local" with access to
 *                     everything; the server binds to 127.0.0.1 and the UI shows a banner.
 *
 * Roles: viewer (read findings/evidence of granted repos) ⊂ analyst (+ record decisions, run
 * validations) ⊂ admin (+ connectors, policies, promotion, live write-back); ingest (CI push /
 * sync into granted repos) is separate. Repo grants: "*", an exact path_with_namespace, or a group
 * prefix "group/sub/*".
 *
 * Sessions are stateless HMAC-signed cookies (short TTL, no server store), so authentication stays
 * synchronous. Cookie-authenticated writes must carry the `x-asast-csrf` header (see csrfViolation).
 */
import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { readFileSync } from "node:fs";

export type Role = "viewer" | "analyst" | "admin" | "ingest";
export type AuthMode = "tokens" | "dev" | "oidc";
/** How the principal was established for this request (drives CSRF rules). */
export type AuthVia = "bearer" | "session" | "dev";
export interface Principal { id: string; name: string; roles: Role[]; repos: string[]; mode: AuthMode; via?: AuthVia; email?: string }
export interface TokenEntry { id: string; name?: string; tokenSha256: string; roles: Role[]; repos: string[] }

export interface OidcSettings {
  issuer: string;                         // e.g. https://gitlab.example.invalid
  clientId: string;
  clientSecret: string;
  redirectUri: string;                    // https://<host>/auth/oidc/callback
  scopes: string[];
  /** GitLab group path → roles. A member of the group (or a subgroup) gets the roles and `group/*`. */
  groupRoles: Record<string, Role[]>;
  /** Users (username or email) who are admins regardless of groups. */
  adminUsers: string[];
}

export type AuthConfig =
  | { mode: "dev" }
  | { mode: "tokens"; entries: TokenEntry[]; sessionSecret?: string; sessionTtlMs?: number }
  | { mode: "oidc"; entries: TokenEntry[]; sessionSecret: string; sessionTtlMs?: number; oidc: OidcSettings };

const ROLES: Role[] = ["viewer", "analyst", "admin", "ingest"];
export const DEV_PRINCIPAL: Principal = { id: "dev-local", name: "Local developer (no authentication)", roles: ["viewer", "analyst", "admin", "ingest"], repos: ["*"], mode: "dev", via: "dev" };
export const SESSION_COOKIE = "asast_session";
export const CSRF_HEADER = "x-asast-csrf";
export const DEFAULT_SESSION_TTL_MS = 8 * 60 * 60 * 1000;

export const hashToken = (token: string) => createHash("sha256").update(token, "utf8").digest("hex");

export function parseTokenEntries(json: unknown): TokenEntry[] {
  if (!Array.isArray(json)) throw new Error("ANALYST_TOKENS_FILE must contain a JSON array");
  return json.map((e, i) => {
    const ok = e && typeof e.id === "string" && /^[\w.@-]{1,128}$/.test(e.id)
      && typeof e.tokenSha256 === "string" && /^[0-9a-f]{64}$/.test(e.tokenSha256)
      && Array.isArray(e.roles) && e.roles.every((r: unknown) => ROLES.includes(r as Role))
      && Array.isArray(e.repos) && e.repos.every((r: unknown) => typeof r === "string" && r.length > 0);
    if (!ok) throw new Error(`ANALYST_TOKENS_FILE entry ${i} is invalid (needs id, tokenSha256 (hex), roles ⊆ ${ROLES.join("/")}, repos[])`);
    return { id: e.id, name: e.name, tokenSha256: e.tokenSha256, roles: e.roles, repos: e.repos };
  });
}

function sessionSecretOf(env: Record<string, string | undefined>, required: boolean): string | undefined {
  const s = env.SESSION_SECRET;
  if (!s) { if (required) throw new Error("AUTH_MODE=oidc requires SESSION_SECRET (≥ 32 characters)"); return undefined; }
  if (s.length < 32) throw new Error("SESSION_SECRET must be at least 32 characters");
  return s;
}

function parseGroupRoles(raw: string | undefined): Record<string, Role[]> {
  if (!raw) return {};
  const v = JSON.parse(raw) as Record<string, unknown>;
  const out: Record<string, Role[]> = {};
  for (const [g, roles] of Object.entries(v)) {
    if (!Array.isArray(roles) || !roles.every((r) => ROLES.includes(r as Role))) throw new Error(`OIDC_GROUP_ROLES["${g}"] must be a list of ${ROLES.join("/")}`);
    out[g.replace(/\/+$/, "")] = roles as Role[];
  }
  return out;
}

/** Reads AUTH_MODE and its settings. Throws when no mode is configured. */
export function loadAuthConfig(env: Record<string, string | undefined> = process.env): AuthConfig {
  const ttl = env.SESSION_TTL_HOURS ? Number(env.SESSION_TTL_HOURS) * 3600_000 : undefined;
  const entries = () => env.ANALYST_TOKENS_FILE ? parseTokenEntries(JSON.parse(readFileSync(env.ANALYST_TOKENS_FILE, "utf8"))) : [];
  if (env.AUTH_MODE === "dev") return { mode: "dev" };
  if (env.AUTH_MODE === "tokens") {
    if (!env.ANALYST_TOKENS_FILE) throw new Error("AUTH_MODE=tokens requires ANALYST_TOKENS_FILE");
    return { mode: "tokens", entries: entries(), sessionSecret: sessionSecretOf(env, false), sessionTtlMs: ttl };
  }
  if (env.AUTH_MODE === "oidc") {
    for (const k of ["OIDC_ISSUER", "OIDC_CLIENT_ID", "OIDC_CLIENT_SECRET", "OIDC_REDIRECT_URI"]) if (!env[k]) throw new Error(`AUTH_MODE=oidc requires ${k}`);
    return {
      mode: "oidc", entries: entries(), sessionSecret: sessionSecretOf(env, true)!, sessionTtlMs: ttl,
      oidc: {
        issuer: env.OIDC_ISSUER!.replace(/\/+$/, ""), clientId: env.OIDC_CLIENT_ID!, clientSecret: env.OIDC_CLIENT_SECRET!,
        redirectUri: env.OIDC_REDIRECT_URI!, scopes: (env.OIDC_SCOPES ?? "openid profile email").split(/[\s,]+/).filter(Boolean),
        groupRoles: parseGroupRoles(env.OIDC_GROUP_ROLES), adminUsers: (env.OIDC_ADMIN_USERS ?? "").split(",").map((s) => s.trim()).filter(Boolean),
      },
    };
  }
  throw new Error("authentication is not configured: set AUTH_MODE=tokens (+ ANALYST_TOKENS_FILE), AUTH_MODE=oidc (GitLab SSO) or, for a local prototype only, AUTH_MODE=dev");
}

// ─── sessions (stateless, HMAC-SHA256) ─────────────────────────────────────────

interface SessionPayload { v: 1; sub: string; name: string; email?: string; roles: Role[]; repos: string[]; mode: AuthMode; iat: number; exp: number }

const b64u = (b: Buffer | string) => Buffer.from(b).toString("base64url");
const sign = (body: string, secret: string) => createHmac("sha256", secret).update(body).digest("base64url");

/** A signed session cookie value for the principal. */
export function issueSession(p: Principal, secret: string, ttlMs = DEFAULT_SESSION_TTL_MS, now = Date.now()): string {
  const payload: SessionPayload = { v: 1, sub: p.id, name: p.name, email: p.email, roles: p.roles, repos: p.repos, mode: p.mode, iat: now, exp: now + ttlMs };
  const body = b64u(JSON.stringify(payload));
  return `${body}.${sign(body, secret)}`;
}

/** The principal of a valid, unexpired session value — or null. */
export function readSession(value: string | undefined | null, secret: string, now = Date.now()): Principal | null {
  if (!value) return null;
  const [body, mac] = value.split(".");
  if (!body || !mac) return null;
  const want = Buffer.from(sign(body, secret)), got = Buffer.from(mac);
  if (want.length !== got.length || !timingSafeEqual(want, got)) return null;
  try {
    const p = JSON.parse(Buffer.from(body, "base64url").toString("utf8")) as SessionPayload;
    if (p.v !== 1 || typeof p.exp !== "number" || p.exp <= now) return null;
    if (!Array.isArray(p.roles) || !p.roles.every((r) => ROLES.includes(r)) || !Array.isArray(p.repos)) return null;
    return { id: p.sub, name: p.name, email: p.email, roles: p.roles, repos: p.repos, mode: p.mode, via: "session" };
  } catch { return null; }
}

export function cookieValue(cookieHeader: string | undefined | null, name: string): string | undefined {
  for (const part of (cookieHeader ?? "").split(";")) {
    const i = part.indexOf("=");
    if (i > 0 && part.slice(0, i).trim() === name) return decodeURIComponent(part.slice(i + 1).trim());
  }
  return undefined;
}

/** Set-Cookie for a session (HttpOnly, SameSite=Strict; Secure unless explicitly local http). */
export function sessionCookie(value: string, o: { ttlMs: number; secure: boolean }): string {
  return `${SESSION_COOKIE}=${encodeURIComponent(value)}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${Math.floor(o.ttlMs / 1000)}${o.secure ? "; Secure" : ""}`;
}
export const clearSessionCookie = (secure: boolean) => `${SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0${secure ? "; Secure" : ""}`;

// ─── authentication ───────────────────────────────────────────────────────────

function bearerPrincipal(entries: TokenEntry[], mode: AuthMode, authorization: string | undefined | null): Principal | null {
  const m = /^Bearer\s+(\S+)$/i.exec(authorization ?? "");
  if (!m) return null;
  const h = Buffer.from(hashToken(m[1]!), "hex");
  const e = entries.find((x) => { const b = Buffer.from(x.tokenSha256, "hex"); return b.length === h.length && timingSafeEqual(b, h); });
  return e ? { id: e.id, name: e.name ?? e.id, roles: e.roles, repos: e.repos, mode, via: "bearer" } : null;
}

/** The principal for a request: Bearer token first, then the session cookie. Null = anonymous. */
export function authenticate(cfg: AuthConfig, authorization: string | undefined | null, cookieHeader?: string | null): Principal | null {
  if (cfg.mode === "dev") return DEV_PRINCIPAL;
  if (authorization) return bearerPrincipal(cfg.entries, cfg.mode, authorization);
  if (cfg.sessionSecret) return readSession(cookieValue(cookieHeader, SESSION_COOKIE), cfg.sessionSecret);
  return null;
}

/** Token → principal for the token-login exchange (no header parsing). */
export function principalForToken(cfg: AuthConfig, token: string): Principal | null {
  if (cfg.mode === "dev") return DEV_PRINCIPAL;
  return bearerPrincipal(cfg.entries, cfg.mode, `Bearer ${token}`);
}

/** A cookie-authenticated state change without the CSRF header is refused (SameSite=Strict is the
 *  first line; the custom header — which a cross-site form cannot set — the second). */
export function csrfViolation(method: string, p: Principal | null, headers: Record<string, string | undefined>): boolean {
  if (!p || p.via !== "session") return false;
  if (["GET", "HEAD", "OPTIONS"].includes(method.toUpperCase())) return false;
  return headers[CSRF_HEADER] !== "1";
}

// ─── authorization ────────────────────────────────────────────────────────────

/** viewer ⊂ analyst ⊂ admin; ingest is separate (CI push tokens are not readers). */
export function hasRole(p: Principal, role: Role): boolean {
  if (p.roles.includes(role)) return true;
  if (role === "viewer") return p.roles.includes("analyst") || p.roles.includes("admin");
  if (role === "analyst") return p.roles.includes("admin");
  return false;
}

export function canAccessRepo(p: Principal, path: string): boolean {
  return p.repos.some((g) => g === "*" || g === path || (g.endsWith("/*") && path.startsWith(g.slice(0, -1))));
}

export const hasAllRepos = (p: Principal) => p.repos.includes("*");

/** Repository ids the principal may see ("all" for a "*" grant). */
export function repoScope(p: Principal, repos: { id: string; path: string }[]): string[] | "all" {
  return hasAllRepos(p) ? "all" : repos.filter((r) => canAccessRepo(p, r.path)).map((r) => r.id);
}

/** Roles + repo grants from GitLab group memberships (fail closed: no matching group → no roles). */
export function principalFromGroups(o: { id: string; name: string; email?: string; username?: string; groups: string[] }, s: OidcSettings): Principal {
  const roles = new Set<Role>();
  const repos = new Set<string>();
  const groups = o.groups.map((g) => g.replace(/\/+$/, ""));
  for (const [g, rs] of Object.entries(s.groupRoles)) {
    const member = groups.filter((u) => u === g || u.startsWith(`${g}/`));
    if (!member.length) continue;
    rs.forEach((r) => roles.add(r));
    for (const m of member) repos.add(`${m}/*`);
  }
  if ((o.username && s.adminUsers.includes(o.username)) || (o.email && s.adminUsers.includes(o.email))) { roles.add("admin"); repos.add("*"); }
  return { id: o.id, name: o.name, email: o.email, roles: [...roles], repos: [...repos], mode: "oidc", via: "session" };
}

/** A new random token and the file entry that grants it (only the hash is stored). */
export function issueToken(o: { id: string; name?: string; roles: Role[]; repos: string[] }): { token: string; entry: TokenEntry } {
  const token = `asast_${randomBytes(24).toString("base64url")}`;
  const entry = { id: o.id, ...(o.name ? { name: o.name } : {}), tokenSha256: hashToken(token), roles: o.roles, repos: o.repos };
  parseTokenEntries([entry]);
  return { token, entry };
}
