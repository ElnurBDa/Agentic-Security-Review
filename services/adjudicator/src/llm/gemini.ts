/** Google Gemini provider (native generateContent API) — "gemini 3+". */
import { estimateTokens, type CompleteOpts, type CompleteResult, type LlmClient } from "./types.ts";

export class GeminiLlm implements LlmClient {
  readonly name: string;
  constructor(
    private apiKey: string,
    private model = process.env.GEMINI_MODEL ?? "gemini-3.1-pro-preview",
    private baseUrl = process.env.GEMINI_BASE_URL ?? "https://generativelanguage.googleapis.com/v1beta",
  ) { this.name = `gemini:${model}`; }

  async complete(opts: CompleteOpts): Promise<CompleteResult> {
    const contents = opts.messages.map((m) => ({
      role: m.role === "assistant" ? "model" : "user",
      parts: [{ text: m.content }],
    }));
    const body: Record<string, unknown> = {
      contents,
      generationConfig: {
        temperature: opts.temperature ?? 0,
        maxOutputTokens: opts.maxTokens ?? 2048,
        ...(opts.json ? { responseMimeType: "application/json" } : {}),
      },
    };
    if (opts.system) body.systemInstruction = { parts: [{ text: opts.system }] };

    const res = await fetch(`${this.baseUrl}/models/${this.model}:generateContent?key=${this.apiKey}`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
    });
    if (!res.ok) throw new Error(`Gemini → HTTP ${res.status}: ${await res.text()}`);
    const j = (await res.json()) as {
      candidates?: Array<{ content?: { parts?: Array<{ text?: string }> } }>;
      usageMetadata?: { promptTokenCount?: number; candidatesTokenCount?: number; totalTokenCount?: number };
    };
    const text = (j.candidates?.[0]?.content?.parts ?? []).map((p) => p.text ?? "").join("");
    const u = j.usageMetadata;
    const promptTokens = u?.promptTokenCount ?? estimateTokens((opts.system ?? "") + opts.messages.map((m) => m.content).join(" "));
    const completionTokens = u?.candidatesTokenCount ?? estimateTokens(text);
    return { text, usage: { promptTokens, completionTokens, totalTokens: promptTokens + completionTokens } };
  }
}
