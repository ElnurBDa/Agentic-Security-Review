/**
 * /auth — browser sessions (design rule).
 *   GET  /auth/session          who am I (never 401 — the SPA decides what to show)
 *   POST /auth/token            exchange an API token for a session cookie (tokens / oidc modes)
 *   POST /auth/logout           clear the session
 *   GET  /auth/oidc/login       GitLab OIDC authorization-code flow with PKCE (S256) + state + nonce
 *   GET  /auth/oidc/callback    code → tokens → userinfo (groups) → roles/repos → session cookie
 * The OIDC transaction (state, verifier, nonce, returnTo) travels in a short-lived HMAC-signed cookie,
 * so no server-side session store is needed. userinfo is read from the issuer over TLS with the access
 * token obtained by the confidential client, which is what establishes the identity.
 */
import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { Elysia, t } from "elysia";
import {
  authenticate, clearSessionCookie, cookieValue, DEV_PRINCIPAL, issueSession, principalForToken, principalFromGroups, sessionCookie,
  DEFAULT_SESSION_TTL_MS, type OidcSettings, type Principal,
} from "@agentic-security-review/ingestion/auth";
import { audit } from "../audit.ts";
import type { Deps } from "../deps.ts";
import { deny, withAuth } from "../http/context.ts";

const OIDC_COOKIE = "asast_oidc";
const b64u = (b: Buffer) => b.toString("base64url");
const safeReturn = (r: unknown) => (typeof r === "string" && r.startsWith("/") && !r.startsWith("//") ? r : "/");
const view = (p: Principal | null) => p && { id: p.id, name: p.name, email: p.email ?? null, roles: p.roles, repos: p.repos, mode: p.mode, via: p.via ?? null };

interface Discovery { authorization_endpoint: string; token_endpoint: string; userinfo_endpoint: string }
let discovery: { issuer: string; at: number; doc: Discovery } | null = null;
async function discover(s: OidcSettings): Promise<Discovery> {
  if (discovery && discovery.issuer === s.issuer && Date.now() - discovery.at < 3600_000) return discovery.doc;
  const res = await fetch(`${s.issuer}/.well-known/openid-configuration`);
  if (!res.ok) throw new Error(`OIDC discovery failed: HTTP ${res.status}`);
  const doc = (await res.json()) as Discovery;
  discovery = { issuer: s.issuer, at: Date.now(), doc };
  return doc;
}

function sealTx(tx: Record<string, string>, secret: string): string {
  const body = b64u(Buffer.from(JSON.stringify({ ...tx, exp: Date.now() + 10 * 60_000 })));
  return `${body}.${createHmac("sha256", secret).update(body).digest("base64url")}`;
}
function openTx(v: string | undefined, secret: string): Record<string, string> | null {
  if (!v) return null;
  const [body, mac] = v.split(".");
  if (!body || !mac) return null;
  const want = Buffer.from(createHmac("sha256", secret).update(body).digest("base64url")), got = Buffer.from(mac);
  if (want.length !== got.length || !timingSafeEqual(want, got)) return null;
  const tx = JSON.parse(Buffer.from(body, "base64url").toString()) as Record<string, string> & { exp: number };
  return tx.exp > Date.now() ? tx : null;
}

export function authRoutes(deps: Deps) {
  const { config } = deps;
  const auth = config.auth;
  const ttl = (auth.mode !== "dev" && auth.sessionTtlMs) || DEFAULT_SESSION_TTL_MS;
  const secret = auth.mode !== "dev" ? auth.sessionSecret : undefined;
  const txCookie = (v: string, maxAge: number) => `${OIDC_COOKIE}=${encodeURIComponent(v)}; Path=/auth/oidc; HttpOnly; SameSite=Lax; Max-Age=${maxAge}${config.secureCookies ? "; Secure" : ""}`;

  const session = new Elysia({ prefix: "/auth" }).use(withAuth(auth))
    .get("/session", ({ principal }) => ({
      authenticated: !!principal, principal: view(principal), mode: auth.mode,
      tokenLogin: auth.mode !== "dev" && !!secret, oidc: auth.mode === "oidc", devBanner: auth.mode === "dev",
    }))
    .post("/logout", ({ set }) => {
      set.headers["set-cookie"] = clearSessionCookie(config.secureCookies);
      return { ok: true };
    });

  const login = new Elysia({ prefix: "/auth" })
    .post("/token", async ({ body, set }) => {
      if (auth.mode === "dev") return { ok: true, principal: view(DEV_PRINCIPAL) };
      if (!secret) return deny(set, 400, "browser sessions are disabled on this server (SESSION_SECRET not set) — send the token as a Bearer header");
      const p = principalForToken(auth, body.token.trim());
      if (!p || p.roles.every((r) => r === "ingest")) { await new Promise((r) => setTimeout(r, 400)); return deny(set, 401, "unknown token"); }
      set.headers["set-cookie"] = sessionCookie(issueSession(p, secret, ttl), { ttlMs: ttl, secure: config.secureCookies });
      await audit(`user:${p.id}`, "auth.token-login", "principal", p.id);
      return { ok: true, principal: view(p) };
    }, { body: t.Object({ token: t.String({ minLength: 8, maxLength: 512 }) }) })
    .get("/oidc/login", async ({ query, set }) => {
      if (auth.mode !== "oidc") return deny(set, 404, "single sign-on is not configured");
      const d = await discover(auth.oidc);
      const verifier = b64u(randomBytes(32)), state = b64u(randomBytes(16)), nonce = b64u(randomBytes(16));
      const challenge = b64u(createHash("sha256").update(verifier).digest());
      const url = new URL(d.authorization_endpoint);
      url.search = new URLSearchParams({ client_id: auth.oidc.clientId, redirect_uri: auth.oidc.redirectUri, response_type: "code", scope: auth.oidc.scopes.join(" "), state, nonce, code_challenge: challenge, code_challenge_method: "S256" }).toString();
      set.headers["set-cookie"] = txCookie(sealTx({ verifier, state, nonce, returnTo: safeReturn(query.returnTo) }, auth.sessionSecret), 600);
      set.status = 302; set.headers.location = url.toString();
      return "";
    }, { query: t.Object({ returnTo: t.Optional(t.String({ maxLength: 500 })) }) })
    .get("/oidc/callback", async ({ query, headers, set }) => {
      if (auth.mode !== "oidc") return deny(set, 404, "single sign-on is not configured");
      const tx = openTx(cookieValue(headers.cookie, OIDC_COOKIE), auth.sessionSecret);
      set.headers["set-cookie"] = txCookie("", 0);
      if (query.error) return deny(set, 401, `sign-in was cancelled or refused (${query.error})`);
      if (!tx || !query.code || query.state !== tx.state) return deny(set, 400, "sign-in session expired or state mismatch — start again");
      const d = await discover(auth.oidc);
      const tokenRes = await fetch(d.token_endpoint, {
        method: "POST", headers: { "content-type": "application/x-www-form-urlencoded", accept: "application/json" },
        body: new URLSearchParams({ grant_type: "authorization_code", code: query.code, redirect_uri: auth.oidc.redirectUri, client_id: auth.oidc.clientId, client_secret: auth.oidc.clientSecret, code_verifier: tx.verifier! }),
      });
      if (!tokenRes.ok) return deny(set, 401, `token exchange failed (HTTP ${tokenRes.status})`);
      const tokens = (await tokenRes.json()) as { access_token?: string };
      const infoRes = await fetch(d.userinfo_endpoint, { headers: { authorization: `Bearer ${tokens.access_token}` } });
      if (!infoRes.ok) return deny(set, 401, `userinfo failed (HTTP ${infoRes.status})`);
      const info = (await infoRes.json()) as { sub: string; name?: string; nickname?: string; preferred_username?: string; email?: string; groups?: string[] };
      const username = info.preferred_username ?? info.nickname;
      const p = principalFromGroups({ id: username ?? info.sub, name: info.name ?? username ?? info.sub, email: info.email, username, groups: info.groups ?? [] }, auth.oidc);
      if (!p.roles.length) { await audit(`user:${p.id}`, "auth.oidc-denied", "principal", p.id, { groups: info.groups ?? [] }); return deny(set, 403, "your GitLab groups grant no access to Agentic Security Review — ask an administrator"); }
      await audit(`user:${p.id}`, "auth.oidc-login", "principal", p.id, { roles: p.roles });
      set.headers["set-cookie"] = sessionCookie(issueSession(p, auth.sessionSecret, ttl), { ttlMs: ttl, secure: config.secureCookies });
      set.status = 302; set.headers.location = safeReturn(tx.returnTo);
      return "";
    }, { query: t.Object({ code: t.Optional(t.String()), state: t.Optional(t.String()), error: t.Optional(t.String()) }) });

  return new Elysia().use(session).use(login);
}

/** Exposed for tests: which principal a raw request would get. */
export const principalOf = (deps: Deps, headers: Record<string, string | undefined>) => authenticate(deps.config.auth, headers.authorization, headers.cookie);
