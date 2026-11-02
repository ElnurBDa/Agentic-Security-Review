/**
 * Deterministic mock LLM — validates the harness/protocol offline (no API key needed).
 * It reads the ROLE tag in the system prompt and machine-readable markers in the case
 * (SINK / CATEGORY / TRACE_STEPS) to emit role-appropriate structured JSON, mimicking a
 * plausible analyst: real taint flows → supported/TP; trivial structural noise → contradicted/FP;
 * ambiguous → unresolved/inconclusive.
 */
import { estimateTokens, type CompleteOpts, type CompleteResult, type LlmClient } from "./types.ts";

const REAL = /(injection|privacy|traversal|xss|cross-site scripting|ssrf|request forgery\b|deserial|path manipulation|command|sql)/i;
const TRIVIAL = /(password in comment|cookie security|missing .* header|hardcoded|debug|bad practice|unnecessary|empty password)/i;

function grab(text: string, key: string): string | undefined {
  return new RegExp(`${key}:\\s*(.+)`).exec(text)?.[1]?.trim();
}

export class MockLlm implements LlmClient {
  readonly name = "mock";
  async complete(opts: CompleteOpts): Promise<CompleteResult> {
    const sys = opts.system ?? "";
    const body = opts.messages.map((m) => m.content).join("\n");
    const sink = grab(body, "SINK") ?? "unknown:0";
    const [file, lineRaw] = sink.split(":");
    const line = Number(lineRaw) || undefined;
    const category = grab(body, "CATEGORY") ?? "";
    const steps = Number(grab(body, "TRACE_STEPS") ?? "0");
    const cite = [{ file: file ?? "unknown", line, note: `sink: ${category}` }];

    const likelyReal = (steps >= 3 && REAL.test(category)) || (REAL.test(category) && !TRIVIAL.test(category));
    const trivial = TRIVIAL.test(category);
    const stance = likelyReal ? "supported" : trivial ? "contradicted" : "unresolved";
    const outcome = likelyReal ? "supported_tp" : trivial ? "refuted_fp" : "inconclusive";

    const wrap = (obj: unknown): CompleteResult => {
      const text = JSON.stringify(obj);
      return { text, usage: { promptTokens: estimateTokens(sys + body), completionTokens: estimateTokens(text), totalTokens: estimateTokens(sys + body + text) } };
    };

    if (/ROLE: A\.H/i.test(sys)) {
      return wrap({
        argument: `The ${category} is reachable: attacker-controlled input flows ${steps} steps to the sink at ${sink} with no intervening validation.`,
        citations: cite, confidence: likelyReal ? 0.8 : 0.55,
      });
    }
    if (/ROLE: A\.V/i.test(sys)) {
      // adversarial A.V leans toward rejection unless the signal is strong
      const anti = /A\.V-ANTI|adversarial/i.test(sys);
      const s = anti ? (likelyReal ? "supported" : "contradicted") : stance;
      return wrap({
        stance: s, confidence: likelyReal ? 0.75 : 0.5, citations: cite,
        reasoning: likelyReal
          ? `Tainted input reaches a ${category} sink via a ${steps}-step flow; no sanitizer visible.`
          : trivial ? `This ${category} is low-impact hygiene, not an exploitable flaw.`
          : `Decisive control may live in code not shown; unresolved.`,
        needMoreCode: !likelyReal && !trivial,
      });
    }
    // JUDGE / ADJUDICATOR / CLASSIFIER / TRIAGE → emit a verdict
    return wrap({
      outcome, confidence: likelyReal ? 0.75 : trivial ? 0.6 : 0.4, citations: cite,
      reasoning: likelyReal
        ? `Tainted ${category} flow reaches ${sink}; cited. Confirmed pending human PoC.`
        : trivial ? `Cited control/context shows this is not an issue.`
        : `Evidence insufficient; inconclusive (needs more code or a human).`,
    });
  }
}
