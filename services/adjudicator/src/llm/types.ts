/** Minimal LLM abstraction — the controller is provider-agnostic (design rule: model chosen later). */
export interface LlmMessage { role: "user" | "assistant"; content: string }

export interface CompleteOpts {
  system?: string;
  messages: LlmMessage[];
  maxTokens?: number;
  temperature?: number;
  /** ask the provider to return a single JSON object */
  json?: boolean;
}

/** Token usage for cost metering (the single accounting path — the runner consumes these). */
export interface Usage { promptTokens: number; completionTokens: number; totalTokens: number }

export interface CompleteResult { text: string; usage: Usage }

export interface LlmClient {
  readonly name: string;
  complete(opts: CompleteOpts): Promise<CompleteResult>;
}

/** Rough token estimate when a provider doesn't report usage (mock, or missing fields). */
export function estimateTokens(s: string): number { return Math.ceil((s?.length ?? 0) / 4); }
