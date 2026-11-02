/**
 * OpenAI-compatible provider — covers Azure OpenAI, Gemini's OpenAI-compat endpoint, LiteLLM,
 * and the example gateway. Activates when OPENAI_API_KEY (+ OPENAI_BASE_URL) is set.
 */
import { estimateTokens, type CompleteOpts, type CompleteResult, type LlmClient } from "./types.ts";

export class OpenAiCompatLlm implements LlmClient {
  readonly name: string;
  constructor(
    private apiKey: string,
    private model = process.env.OPENAI_MODEL ?? "gpt-4o-mini",
    private baseUrl = process.env.OPENAI_BASE_URL ?? "https://api.openai.com/v1",
  ) { this.name = `openai-compat:${model}`; }

  async complete(opts: CompleteOpts): Promise<CompleteResult> {
    const messages = [
      ...(opts.system ? [{ role: "system", content: opts.system }] : []),
      ...opts.messages.map((m) => ({ role: m.role, content: m.content })),
    ];
    const res = await fetch(`${this.baseUrl}/chat/completions`, {
      method: "POST",
      headers: { Authorization: `Bearer ${this.apiKey}`, "content-type": "application/json" },
      body: JSON.stringify({
        model: this.model,
        temperature: opts.temperature ?? 0,
        max_tokens: opts.maxTokens ?? 4096,
        // NOTE: do NOT force response_format=json_object here. The trusted gateway serves THINKING
        // models (qwen3, gpt-oss) — constrained JSON forbids their <think> block, so they punt with
        // "{}". We let them reason and emit JSON in prose; parseJson strips <think> + extracts it.
        messages,
      }),
    });
    if (!res.ok) throw new Error(`OpenAI-compat → HTTP ${res.status}: ${await res.text()}`);
    const j = (await res.json()) as {
      choices: Array<{ message: { content: string } }>;
      usage?: { prompt_tokens?: number; completion_tokens?: number; total_tokens?: number };
    };
    const text = j.choices[0]?.message.content ?? "";
    const u = j.usage;
    const promptTokens = u?.prompt_tokens ?? estimateTokens(messages.map((m) => m.content).join(" "));
    const completionTokens = u?.completion_tokens ?? estimateTokens(text);
    return { text, usage: { promptTokens, completionTokens, totalTokens: promptTokens + completionTokens } };
  }
}
