import type { LlmClient } from "./types.ts";
import { MockLlm } from "./mock.ts";
import { AnthropicLlm } from "./anthropic.ts";
import { OpenAiCompatLlm } from "./openai-compat.ts";
import { GeminiLlm } from "./gemini.ts";

const env = (k: string) => process.env[k];

function requiredGatewayUrl(): string {
  const url = env("LLM_URL");
  if (!url) throw new Error("LLM_URL is required for the trusted-gateway provider");
  return url;
}

/** A custom-registry connection: its own endpoint + key override the environment. */
export interface Connection { baseUrl?: string | null; apiKey?: string }

/** Construct a specific provider+model (for per-role routing). Governance is enforced upstream.
 *  A `conn` (from the custom registry) supplies its own key/endpoint instead of the environment. */
export function makeClient(provider: string, model?: string, conn?: Connection): LlmClient {
  switch (provider) {
    case "mock": return new MockLlm();
    case "gateway": {
      // custom OpenAI-compatible endpoint — key and URL come from the connection
      if (!conn?.apiKey) throw new Error("custom gateway connection has no API key");
      if (!conn?.baseUrl) throw new Error("custom gateway connection has no endpoint URL");
      return new OpenAiCompatLlm(conn.apiKey, model, conn.baseUrl);
    }
    case "gemini": {
      const key = conn?.apiKey ?? env("GEMINI_API_KEY");
      if (!key) throw new Error("GEMINI_API_KEY not set");
      return new GeminiLlm(key, model ?? env("GEMINI_MODEL") ?? undefined);
    }
    case "trusted-gateway": case "local": {
      const key = conn?.apiKey ?? env("LLM_API_KEY");
      if (!key) throw new Error("LLM_API_KEY not set");
      return new OpenAiCompatLlm(key, model ?? env("LLM_MODEL") ?? "qwen3-14b", conn?.baseUrl ?? requiredGatewayUrl());
    }
    case "openai": {
      const key = conn?.apiKey ?? env("OPENAI_API_KEY");
      if (!key) throw new Error("OPENAI_API_KEY not set");
      return new OpenAiCompatLlm(key, model, conn?.baseUrl ?? env("OPENAI_BASE_URL"));
    }
    case "anthropic": {
      const key = conn?.apiKey ?? env("ANTHROPIC_API_KEY");
      if (!key) throw new Error("ANTHROPIC_API_KEY not set");
      return new AnthropicLlm(key, model);
    }
    default: throw new Error(`unknown provider: ${provider}`);
  }
}

/** The trusted AI gateway (OpenAI-compatible) via LLM_URL / LLM_API_KEY / LLM_MODEL. */
function trustedGateway(): LlmClient {
  const key = env("LLM_API_KEY");
  if (!key) throw new Error("LLM_API_KEY not set");
  return new OpenAiCompatLlm(key, env("LLM_MODEL") ?? "qwen3-14b", requiredGatewayUrl());
}

/**
 * Pick a provider (design rule — chosen later / benchmarked). Explicit via LLM_PROVIDER, else
 * auto-detect by which key is present, else the offline mock.
 *   gemini   → GEMINI_API_KEY (native Gemini API, "gemini 3+")
 *   trusted-gateway    → LLM_URL/LLM_API_KEY/LLM_MODEL (trusted gateway, qwen3-14b / gpt-oss-120b)
 *   openai   → OPENAI_API_KEY (+ OPENAI_BASE_URL)
 *   anthropic→ ANTHROPIC_API_KEY
 */
export function makeLlm(provider = env("LLM_PROVIDER")): LlmClient {
  switch (provider) {
    case "mock": return new MockLlm();
    case "gemini": {
      if (!env("GEMINI_API_KEY")) throw new Error("GEMINI_API_KEY not set");
      return new GeminiLlm(env("GEMINI_API_KEY")!);
    }
    case "trusted-gateway": case "local": return trustedGateway();
    case "anthropic": {
      if (!env("ANTHROPIC_API_KEY")) throw new Error("ANTHROPIC_API_KEY not set");
      return new AnthropicLlm(env("ANTHROPIC_API_KEY")!);
    }
    case "openai": {
      if (!env("OPENAI_API_KEY")) throw new Error("OPENAI_API_KEY not set");
      return new OpenAiCompatLlm(env("OPENAI_API_KEY")!);
    }
  }
  // auto-detect
  if (env("GEMINI_API_KEY")) return new GeminiLlm(env("GEMINI_API_KEY")!);
  if (env("LLM_API_KEY")) return trustedGateway();
  if (env("ANTHROPIC_API_KEY")) return new AnthropicLlm(env("ANTHROPIC_API_KEY")!);
  if (env("OPENAI_API_KEY")) return new OpenAiCompatLlm(env("OPENAI_API_KEY")!);
  return new MockLlm();
}
