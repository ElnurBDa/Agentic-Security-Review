/** Sessions, CSRF, role hierarchy and GitLab-group mapping (design rule). No database needed. */
import { describe, expect, test } from "bun:test";
import {
  authenticate, csrfViolation, CSRF_HEADER, DEV_PRINCIPAL, hasRole, hashToken, issueSession, loadAuthConfig,
  principalFromGroups, readSession, SESSION_COOKIE, sessionCookie, type AuthConfig, type OidcSettings, type Principal,
} from "../src/auth.ts";

const SECRET = "s".repeat(40);
const alice: Principal = { id: "alice", name: "Alice", roles: ["analyst"], repos: ["team-a/*"], mode: "tokens" };

describe("stateless sessions", () => {
  test("round-trip keeps identity, roles and repos; marks via=session", () => {
    const p = readSession(issueSession(alice, SECRET), SECRET)!;
    expect(p).toMatchObject({ id: "alice", roles: ["analyst"], repos: ["team-a/*"], via: "session" });
  });
  test("tampering, a wrong secret and expiry are all rejected", () => {
    const v = issueSession(alice, SECRET);
    const [body, mac] = v.split(".");
    const forged = Buffer.from(JSON.stringify({ ...JSON.parse(Buffer.from(body!, "base64url").toString()), roles: ["admin"] })).toString("base64url");
    expect(readSession(`${forged}.${mac}`, SECRET)).toBeNull();
    expect(readSession(v, "x".repeat(40))).toBeNull();
    expect(readSession(issueSession(alice, SECRET, 1000, 0), SECRET, 5000)).toBeNull();
    expect(readSession("garbage", SECRET)).toBeNull();
  });
  test("cookie is HttpOnly + SameSite=Strict (+ Secure unless local)", () => {
    expect(sessionCookie("v", { ttlMs: 3600_000, secure: true })).toMatch(/HttpOnly; SameSite=Strict; Max-Age=3600; Secure/);
    expect(sessionCookie("v", { ttlMs: 3600_000, secure: false })).not.toMatch(/Secure/);
  });
});

describe("authenticate", () => {
  const cfg: AuthConfig = { mode: "tokens", sessionSecret: SECRET, entries: [{ id: "ci", tokenSha256: hashToken("tok"), roles: ["ingest"], repos: ["*"] }] };
  test("bearer wins and is marked via=bearer; a bad bearer does not fall back to the cookie", () => {
    const cookie = `${SESSION_COOKIE}=${encodeURIComponent(issueSession(alice, SECRET))}`;
    expect(authenticate(cfg, "Bearer tok", cookie)?.via).toBe("bearer");
    expect(authenticate(cfg, "Bearer nope", cookie)).toBeNull();
    expect(authenticate(cfg, undefined, cookie)?.id).toBe("alice");
  });
  test("cookies are ignored when no session secret is configured", () => {
    const noSessions: AuthConfig = { mode: "tokens", entries: [] };
    expect(authenticate(noSessions, undefined, `${SESSION_COOKIE}=${issueSession(alice, SECRET)}`)).toBeNull();
  });
  test("dev mode is the all-access local principal, now including admin", () => {
    expect(authenticate({ mode: "dev" }, undefined)).toBe(DEV_PRINCIPAL);
    expect(hasRole(DEV_PRINCIPAL, "admin")).toBe(true);
  });
});

describe("CSRF", () => {
  const session = { ...alice, via: "session" as const };
  test("cookie writes need the header; reads and bearer/dev requests do not", () => {
    expect(csrfViolation("POST", session, {})).toBe(true);
    expect(csrfViolation("POST", session, { [CSRF_HEADER]: "1" })).toBe(false);
    expect(csrfViolation("GET", session, {})).toBe(false);
    expect(csrfViolation("POST", { ...alice, via: "bearer" }, {})).toBe(false);
    expect(csrfViolation("DELETE", DEV_PRINCIPAL, {})).toBe(false);
    expect(csrfViolation("POST", null, {})).toBe(false);
  });
});

describe("roles", () => {
  test("viewer ⊂ analyst ⊂ admin; ingest stays separate", () => {
    const admin: Principal = { ...alice, roles: ["admin"] };
    expect(hasRole(admin, "viewer") && hasRole(admin, "analyst") && hasRole(admin, "admin")).toBe(true);
    expect(hasRole(admin, "ingest")).toBe(false);
    expect(hasRole(alice, "admin")).toBe(false);
    expect(hasRole({ ...alice, roles: ["ingest"] }, "viewer")).toBe(false);
  });
});

describe("GitLab group mapping", () => {
  const s: OidcSettings = {
    issuer: "https://gitlab.example", clientId: "c", clientSecret: "x", redirectUri: "https://app/cb", scopes: ["openid"],
    groupRoles: { "example/appsec": ["analyst"], example: ["viewer"] }, adminUsers: ["boss"],
  };
  test("membership of a mapped group (or subgroup) grants its roles and the group's repos", () => {
    const p = principalFromGroups({ id: "u1", name: "U", groups: ["example/appsec", "other/team"] }, s);
    expect(p.roles.sort()).toEqual(["analyst", "viewer"]);
    expect(p.repos.sort()).toEqual(["example/appsec/*"]);
  });
  test("fail closed: no mapped group → no roles, no repos", () => {
    const p = principalFromGroups({ id: "u2", name: "U", groups: ["marketing"] }, s);
    expect(p.roles).toEqual([]);
    expect(p.repos).toEqual([]);
  });
  test("admin users get admin + all repos", () => {
    expect(principalFromGroups({ id: "u3", name: "B", username: "boss", groups: [] }, s)).toMatchObject({ roles: ["admin"], repos: ["*"] });
  });
});

describe("configuration", () => {
  test("oidc needs its settings and a long session secret", () => {
    expect(() => loadAuthConfig({ AUTH_MODE: "oidc" })).toThrow(/OIDC_ISSUER/);
    const base = { AUTH_MODE: "oidc", OIDC_ISSUER: "https://gl/", OIDC_CLIENT_ID: "c", OIDC_CLIENT_SECRET: "s", OIDC_REDIRECT_URI: "https://a/cb" };
    expect(() => loadAuthConfig(base)).toThrow(/SESSION_SECRET/);
    expect(() => loadAuthConfig({ ...base, SESSION_SECRET: "short" })).toThrow(/32/);
    const cfg = loadAuthConfig({ ...base, SESSION_SECRET: SECRET, OIDC_GROUP_ROLES: '{"example/":["analyst"]}' });
    expect(cfg.mode).toBe("oidc");
    if (cfg.mode === "oidc") { expect(cfg.oidc.issuer).toBe("https://gl"); expect(cfg.oidc.groupRoles).toEqual({ example: ["analyst"] }); }
    expect(() => loadAuthConfig({ ...base, SESSION_SECRET: SECRET, OIDC_GROUP_ROLES: '{"example":["root"]}' })).toThrow(/OIDC_GROUP_ROLES/);
  });
});
