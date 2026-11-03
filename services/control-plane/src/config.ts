/**
 * Control-plane configuration — every environment variable is read HERE, once, into a typed object
 * that is passed down explicitly (no module reads process.env on its own except the frozen
 * adjudicator, which keeps its own variables). Fails closed: missing auth / weak keys refuse to start.
 */
import { loadAuthConfig, type AuthConfig } from "@agentic-security-review/ingestion/auth";
import { resolve } from "node:path";

export interface ControlPlaneConfig {
  port: number;
  host: string;
  /** Public origin (for OIDC redirects and CI snippets), e.g. https://triage.example.invalid */
  publicUrl: string;
  /** Built web app (apps/web/dist); absent → API only. */
  webDist: string | null;
  /** Cookies get `Secure` unless the public URL is plain-http localhost. */
  secureCookies: boolean;
  auth: AuthConfig;
  workers: {
    /** Parallel analysis workers in this process (0 = API only). */
    analysis: number;
    sync: boolean;
    scheduler: boolean;
    coordinator: boolean;
    pollMs: number;
  };
  paid: { enabled: boolean; tokenCeiling: number | null; gatewayPrefix: string };
  secrets: { key: Buffer | null; oldKeys: Buffer[] };
  /** The offline mock may be used for execution (worker started with LLM_PROVIDER=mock). */
  mockExecution: boolean;
  databaseUrl: string;
}

function key(b64: string | undefined, name: string): Buffer | null {
  if (!b64) return null;
  const k = Buffer.from(b64, "base64");
  if (k.length !== 32) throw new Error(`${name} must be 32 bytes, base64-encoded (openssl rand -base64 32)`);
  return k;
}

export function loadConfig(env: Record<string, string | undefined> = process.env): ControlPlaneConfig {
  const auth = loadAuthConfig(env);
  const port = Number(env.PORT ?? 3000);
  const host = auth.mode === "dev" ? "127.0.0.1" : (env.HOST ?? "0.0.0.0");
  const publicUrl = (env.PUBLIC_URL ?? `http://localhost:${port}`).replace(/\/+$/, "");
  const paidEnabled = env.ANALYSIS_PAID_PROVIDERS === "on";
  const ceiling = env.ANALYSIS_PAID_TOKEN_CEILING ? Number(env.ANALYSIS_PAID_TOKEN_CEILING) : null;
  if (paidEnabled && !(ceiling && ceiling > 0)) throw new Error("ANALYSIS_PAID_PROVIDERS=on requires ANALYSIS_PAID_TOKEN_CEILING (a positive token count) — the spend guard is mandatory");
  if (paidEnabled && !env.LLM_URL) throw new Error("paid execution requires LLM_URL for the spend guard");
  const workersOff = env.WORKERS === "off";
  return {
    port, host, publicUrl,
    webDist: env.WEB_DIST === "off" ? null : resolve(env.WEB_DIST ?? new URL("../../../apps/web/dist", import.meta.url).pathname),
    secureCookies: !/^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(publicUrl),
    auth,
    workers: {
      analysis: workersOff ? 0 : Math.max(0, Math.min(16, Number(env.ANALYSIS_WORKERS ?? 2))),
      sync: !workersOff && env.SYNC_WORKER !== "off",
      scheduler: !workersOff && env.SCHEDULER !== "off",
      coordinator: !workersOff && env.RUN_COORDINATOR !== "off",
      pollMs: Number(env.WORKER_POLL_MS ?? 750),
    },
    paid: { enabled: paidEnabled, tokenCeiling: ceiling, gatewayPrefix: env.LLM_URL ?? "https://gateway.example.invalid/v1" },
    secrets: { key: key(env.SECRETS_MASTER_KEY, "SECRETS_MASTER_KEY"), oldKeys: (env.SECRETS_OLD_KEYS ?? "").split(",").filter(Boolean).map((k, i) => key(k, `SECRETS_OLD_KEYS[${i}]`)!) },
    mockExecution: env.LLM_PROVIDER === "mock",
    databaseUrl: env.DATABASE_URL ?? "",
  };
}
