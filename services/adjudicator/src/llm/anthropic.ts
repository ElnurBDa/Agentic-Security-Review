/** Claude provider (activates when ANTHROPIC_API_KEY is set). */
import { estimateTokens, type CompleteOpts, type CompleteResult, type LlmClient } from "./types.ts";

export class AnthropicLlm implements LlmClient {
  readonly name: string;
  constructor(
    private apiKey: string,
    private model = process.env.ANTHROPIC_MODEL ?? "claude-sonnet-4-6",
    private baseUrl = process.env.ANTHROPIC_BASE_URL ?? "https://api.anthropic.com",
  ) { this.name = `anthropic:${model}`; }

  async complete(opts: CompleteOpts): Promise<CompleteResult> {
    const system = (opts.system ?? "") + (opts.json ? "\n\nRespond with a single JSON object and nothing else." : "");
    const res = await fetch(`${this.baseUrl}/v1/messages`, {
      method: "POST",
      headers: {
        "x-api-key": this.apiKey,
        "anthropic-version": "2023-06-01",
        "content-type": "application/json",
      },
      body: JSON.stringify({
        model: this.model,
        max_tokens: opts.maxTokens ?? 1024,
        temperature: opts.temperature ?? 0,
        system,
        messages: opts.messages.map((m) => ({ role: m.role, content: m.content })),
      }),
    });
    if (!res.ok) throw new Error(`Anthropic → HTTP ${res.status}: ${await res.text()}`);
    const j = (await res.json()) as {
      content: Array<{ type: string; text?: string }>;
      usage?: { input_tokens?: number; output_tokens?: number };
    };
    const text = j.content.filter((c) => c.type === "text").map((c) => c.text).join("");
    const promptTokens = j.usage?.input_tokens ?? estimateTokens(system + opts.messages.map((m) => m.content).join(" "));
    const completionTokens = j.usage?.output_tokens ?? estimateTokens(text);
    return { text, usage: { promptTokens, completionTokens, totalTokens: promptTokens + completionTokens } };
  }
}
