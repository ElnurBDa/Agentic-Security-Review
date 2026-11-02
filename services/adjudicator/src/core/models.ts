/** Source-bearing roles require an explicitly approved gateway or provider connection. */
import type { Caps, Role, RoleModel, StrategyConfig } from "./types.ts";
import type { LlmClient } from "../llm/types.ts";
import { makeClient } from "../llm/factory.ts";

export type RoleGovernance = "code" | "reasoning";

export const ROLE_GOVERNANCE: Record<Role, RoleGovernance> = {
  av: "code", "av-anti": "code", ah: "code", judge: "code", triage: "code", classifier: "code",
};

export const DEFAULT_MODEL = "qwen3-14b";
export const SECOND_AXIS_MODEL = "gpt-oss-120b";

export const DEFAULT_CAPS: Caps = {
  maxCalls: 24, maxTokens: 120_000, maxMs: 300_000,
  maxRounds: 6, maxFetches: 8, maxFetchBytes: 20_000,
};

/** Default provider: trusted, unless the whole run is forced to the offline mock. */
function defaultProvider(): "trusted-gateway" | "mock" {
  return process.env.LLM_PROVIDER === "mock" ? "mock" : "trusted-gateway";
}

export function makeDefaultConfig(over: Partial<StrategyConfig> = {}): StrategyConfig {
  return {
    rounds: 2, panelK: 3, samples: 5, roleModels: {}, repeat: 0, extra: {},
    ...over,
  };
}

/** Resolve a role → concrete client, honoring governance + config.roleModels + defaults. */
export function resolveRoleClient(role: Role, config: StrategyConfig): { client: LlmClient; model: RoleModel } {
  const gov = ROLE_GOVERNANCE[role];
  const rm: RoleModel = config.roleModels[role] ?? { provider: defaultProvider(), model: DEFAULT_MODEL };
  // mock allowed for a code role ONLY in a whole-run offline mock; gemini allowed for code roles
  // ONLY when ALLOW_GEMINI_CODE=1 (explicit benchmark opt-in to send source to Google).
  const offlineMock = process.env.LLM_PROVIDER === "mock";
  const geminiOk = rm.provider === "gemini" && process.env.ALLOW_GEMINI_CODE === "1";
  const anthropicOk = rm.provider === "anthropic" && process.env.ALLOW_ANTHROPIC_CODE === "1";
  // a custom-registry connection may carry code if the operator enabled code egress on it (the
  // per-connection form of ALLOW_*_CODE); the control plane only sets this flag from that setting.
  const customOk = rm.codeEgress === true;
  if (gov === "code" && rm.provider === "trusted-gateway" && process.env.ALLOW_GATEWAY_CODE !== "1") {
    throw new Error("governance: trusted gateway requires ALLOW_GATEWAY_CODE=1 for source-code egress");
  }
  if (gov === "code" && rm.provider !== "trusted-gateway" && !(rm.provider === "mock" && offlineMock) && !geminiOk && !anthropicOk && !customOk) {
    throw new Error(`governance: role "${role}" is code-bearing and must use the trusted gateway (got "${rm.provider}")`);
  }
  return { client: makeClient(rm.provider, rm.model, { baseUrl: rm.baseUrl, apiKey: rm.apiKey }), model: rm };
}
