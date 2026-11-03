/** In-process control plane for tests: app.handle() (no socket), a local event bus, explicit auth. */
import { hashToken, type AuthConfig } from "@agentic-security-review/ingestion/auth";
import { loadConfig, type ControlPlaneConfig } from "../src/config.ts";
import { makeControlPlane, makeDeps } from "../src/app.ts";
import { LocalEventBus } from "../src/events/bus.ts";
import { DbSecretStore } from "../src/secrets/store.ts";
import { seedDefaults } from "../src/seed.ts";

export const KEY = Buffer.alloc(32, 7);
export const TOK = { admin: "tok-admin-0000000", alice: "tok-alice-0000000", vic: "tok-vic-00000000", ci: "tok-ci-0000000000" };

export function testAuth(repos: { alice: string[]; vic: string[] }): AuthConfig {
  return {
    mode: "tokens", sessionSecret: "x".repeat(40), entries: [
      { id: "admin", tokenSha256: hashToken(TOK.admin), roles: ["admin"], repos: ["*"] },
      { id: "alice", tokenSha256: hashToken(TOK.alice), roles: ["analyst"], repos: repos.alice },
      { id: "vic", tokenSha256: hashToken(TOK.vic), roles: ["viewer"], repos: repos.vic },
      { id: "ci", tokenSha256: hashToken(TOK.ci), roles: ["ingest"], repos: ["*"] },
    ],
  };
}

export async function makeTestPlane(auth: AuthConfig) {
  const base = loadConfig({ AUTH_MODE: "dev", WEB_DIST: "off", LLM_PROVIDER: "mock", ANALYSIS_WORKERS: "2", DATABASE_URL: process.env.DATABASE_URL, PUBLIC_URL: "https://asast.test" });
  const config: ControlPlaneConfig = { ...base, auth, secrets: { key: KEY, oldKeys: [] } };
  const bus = new LocalEventBus();
  const deps = makeDeps(config, { bus, secrets: new DbSecretStore(KEY) });
  await seedDefaults();
  const app = makeControlPlane(deps);
  const call = async (method: string, path: string, o: { token?: string; body?: unknown; raw?: string | Uint8Array | ArrayBuffer; headers?: Record<string, string> } = {}) => {
    const headers: Record<string, string> = { ...(o.headers ?? {}) };
    if (o.token) headers.authorization = `Bearer ${o.token}`;
    if (o.body !== undefined) headers["content-type"] = "application/json";
    const res = await app.handle(new Request(`http://local${path}`, { method, headers, body: (o.raw as never) ?? (o.body !== undefined ? JSON.stringify(o.body) : undefined) }));
    const text = await res.text();
    let json: any; try { json = JSON.parse(text); } catch { json = text; }
    return { status: res.status, json, headers: res.headers };
  };
  return { app, deps, bus, config, call };
}
