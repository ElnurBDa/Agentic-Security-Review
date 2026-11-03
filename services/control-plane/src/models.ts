/**
 * Which models a run may name, and what actually executes. Governance stays where it is (the
 * frozen adjudicator: code-bearing roles → trusted gateway; Gemini only with ALLOW_GEMINI_CODE);
 * this module only decides availability on THIS server and substitutes the offline mock — openly,
 * recorded on the run and every job — when paid execution is disabled.
 */
import { KNOWN_MODELS, type ModelInfo } from "@agentic-security-review/domain";
import type { ControlPlaneConfig } from "./config.ts";
import { registryCatalog, resolveCustomModel, type ResolvedConnection } from "./settings/registry.ts";

export interface ModelAvailability extends ModelInfo { available: boolean; reason: string | null }

type Secrets = { key: Buffer | null; oldKeys: Buffer[] };

/** Built-ins + custom-registry models — the catalog the UI shows and runs may name. */
export async function fullCatalog(cfg: ControlPlaneConfig): Promise<ModelAvailability[]> {
  return [...modelCatalog(cfg), ...(await registryCatalog(cfg))];
}

export function modelCatalog(cfg: ControlPlaneConfig, env: Record<string, string | undefined> = process.env): ModelAvailability[] {
  return KNOWN_MODELS.map((m) => {
    let reason: string | null = null;
    if (m.provider === "mock") reason = cfg.mockExecution ? null : "the worker is not started with LLM_PROVIDER=mock";
    else if (!cfg.paid.enabled) reason = "paid providers are disabled on this server (ANALYSIS_PAID_PROVIDERS)";
    else if (m.provider === "trusted-gateway" && (!env.LLM_API_KEY || !env.LLM_URL || env.ALLOW_GATEWAY_CODE !== "1")) reason = "Gateway needs LLM_URL, LLM_API_KEY and ALLOW_GATEWAY_CODE=1";
    else if (m.provider === "gemini" && (!env.GEMINI_API_KEY || env.ALLOW_GEMINI_CODE !== "1")) reason = "Gemini needs GEMINI_API_KEY and ALLOW_GEMINI_CODE=1 (code egress opt-in)";
    else if (m.provider === "anthropic" && !env.ANTHROPIC_API_KEY) reason = "Anthropic needs ANTHROPIC_API_KEY (and ALLOW_ANTHROPIC_CODE=1 for code roles)";
    else if (m.provider === "openai" && !env.OPENAI_API_KEY) reason = "OpenAI needs OPENAI_API_KEY";
    return { ...m, available: reason === null, reason };
  });
}

export interface ExecutionModel { requested: string; executed: string; provider: string; substituted: boolean; reason: string | null }

/** The model a job will really run on. Unavailable paid models fall back to the mock (if allowed). */
export function executionModel(requested: string | undefined, cfg: ControlPlaneConfig, fallback = "gpt-oss-120b"): ExecutionModel {
  const want = requested ?? fallback;
  const cat = modelCatalog(cfg);
  const m = cat.find((x) => x.id === want);
  if (m?.available) return { requested: want, executed: m.id, provider: m.provider, substituted: false, reason: null };
  const mock = cat.find((x) => x.provider === "mock")!;
  if (!mock.available) throw new Error(`model "${want}" is unavailable (${m?.reason ?? "unknown model"}) and offline mock execution is not enabled`);
  return { requested: want, executed: "mock", provider: "mock", substituted: true, reason: m?.reason ?? `unknown model "${want}"` };
}

const ROLES = ["av", "av-anti", "ah", "judge", "triage", "classifier"] as const;

type RoleEntry = { provider: string; model: string; baseUrl?: string; apiKey?: string; codeEgress?: boolean };

/** Per-role routing for one job (mirrors the experiment runner's configFor for E2/E3). For a custom
 *  model, every role gets the connection (endpoint + key) and its code-egress opt-in. */
export function roleModelsFor(strategy: string, em: ExecutionModel, opts: { secondModel?: string; conn?: ResolvedConnection } = {}): Record<string, RoleEntry> {
  if (opts.conn) {
    const entry: RoleEntry = { provider: em.provider, model: opts.conn.modelName, baseUrl: opts.conn.baseUrl ?? undefined, apiKey: opts.conn.apiKey, codeEgress: opts.conn.codeEgress };
    return Object.fromEntries(ROLES.map((r) => [r, { ...entry }]));
  }
  const provider = em.provider as "trusted-gateway" | "gemini" | "anthropic" | "openai" | "mock";
  const rm: Record<string, RoleEntry> = Object.fromEntries(ROLES.map((r) => [r, { provider, model: em.executed }]));
  if (strategy === "e2-multimodel" && provider === "trusted-gateway") rm["av-anti"] = { provider, model: opts.secondModel ?? (em.executed === "gpt-oss-120b" ? "qwen3-14b" : "gpt-oss-120b") };
  return rm;
}

/** Resolve a requested model id for display/plan (no secret). Custom ids via the registry catalog. */
export async function resolveExecutionMeta(requested: string | undefined, cfg: ControlPlaneConfig, fallback = "gpt-oss-120b"): Promise<ExecutionModel> {
  const want = requested ?? fallback;
  if (KNOWN_MODELS.some((m) => m.id === want)) return executionModel(want, cfg);
  const m = (await registryCatalog(cfg)).find((x) => x.id === want);
  if (m?.available) return { requested: want, executed: m.id, provider: m.provider, substituted: false, reason: null };
  const mock = modelCatalog(cfg).find((x) => x.provider === "mock")!;
  if (!mock.available) throw new Error(`model "${want}" is unavailable (${m?.reason ?? "unknown model"}) and offline mock execution is not enabled`);
  return { requested: want, executed: "mock", provider: "mock", substituted: true, reason: m?.reason ?? `unknown model "${want}"` };
}

/** Full resolution for execution: decrypts the connection key for a custom model. */
export async function resolveExecution(requested: string | undefined, cfg: ControlPlaneConfig, secrets: Secrets, fallback = "gpt-oss-120b"): Promise<{ em: ExecutionModel; conn?: ResolvedConnection }> {
  const want = requested ?? fallback;
  if (KNOWN_MODELS.some((m) => m.id === want)) return { em: executionModel(want, cfg) };
  const conn = await resolveCustomModel(want, secrets);
  const m = (await registryCatalog(cfg)).find((x) => x.id === want);
  if (conn && m?.available) return { em: { requested: want, executed: want, provider: m.provider, substituted: false, reason: null }, conn };
  const mock = modelCatalog(cfg).find((x) => x.provider === "mock")!;
  if (!mock.available) throw new Error(`model "${want}" is unavailable (${m?.reason ?? "unknown model"}) and offline mock execution is not enabled`);
  return { em: { requested: want, executed: "mock", provider: "mock", substituted: true, reason: m?.reason ?? `unknown model "${want}"` } };
}
