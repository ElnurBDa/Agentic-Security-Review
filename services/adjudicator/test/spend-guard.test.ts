import { afterAll, beforeEach, describe, expect, test } from "bun:test";
import { installSpendGuard, promptBound } from "../src/benchmark/spend-guard.ts";
import { OpenAiCompatLlm } from "../src/llm/openai-compat.ts";

// fake OpenAI-compatible gateway; behaviour chosen per request via the model name
let hits = 0;
const server = Bun.serve({
  port: 0,
  async fetch(req) {
    hits++;
    const b = (await req.json()) as any;
    const mode = String(b.model);
    if (mode === "slow") await Bun.sleep(150);
    if (mode === "error") return new Response("boom", { status: 500 });
    if (mode === "no-usage") return Response.json({ choices: [{ message: { content: "{}" } }] });
    const completion = mode === "overrun" ? b.max_tokens + 50 : 40;
    return Response.json({
      choices: [{ message: { content: "{}" } }],
      usage: { prompt_tokens: 100, completion_tokens: completion, total_tokens: 100 + completion, completion_tokens_details: { reasoning_tokens: 30 } },
    });
  },
});
const base = `http://127.0.0.1:${server.port}/v1`;
const ask = (model: string, maxTokens = 200) => new OpenAiCompatLlm("k", model, base).complete({ messages: [{ role: "user", content: "x".repeat(100) }], maxTokens });
const reservationFor = (maxTokens: number) => promptBound([{ content: "x".repeat(100) }]) + maxTokens;

afterAll(() => server.stop(true));
beforeEach(() => { hits = 0; });

describe("spend guard (request-level hard cap)", () => {
  test("charges the gateway-reported usage (completion incl. reasoning), records reasoning tokens", async () => {
    const g = installSpendGuard({ cap: 100_000, matchPrefix: base });
    try {
      const r = await ask("ok");
      expect(r.usage.totalTokens).toBe(140);
      expect(g.state).toMatchObject({ charged: 140, reserved: 0, requests: 1, refused: 0, reasoningTokens: 30, fullReservationCharges: 0 });
    } finally { g.uninstall(); }
  });

  test("refuses BEFORE sending when the reservation does not fit — the gateway is never hit", async () => {
    const g = installSpendGuard({ cap: reservationFor(200) - 1, matchPrefix: base });
    try {
      await expect(ask("ok")).rejects.toThrow("spend guard");
      expect(hits).toBe(0);
      expect(g.state).toMatchObject({ charged: 0, refused: 1, requests: 0 });
    } finally { g.uninstall(); }
  });

  test("an HTTP error or a usage-less response is charged the full reservation", async () => {
    const g = installSpendGuard({ cap: 100_000, matchPrefix: base });
    try {
      await expect(ask("error")).rejects.toThrow("HTTP 500");
      await ask("no-usage");
      expect(g.state.charged).toBe(2 * reservationFor(200));
      expect(g.state.fullReservationCharges).toBe(2);
    } finally { g.uninstall(); }
  });

  test("a gateway that ignores max_tokens halts the guard; nothing more is sent", async () => {
    const g = installSpendGuard({ cap: 100_000, matchPrefix: base });
    try {
      await ask("overrun");
      expect(g.state.halted).toContain("output bound not enforced");
      const before = hits;
      await expect(ask("ok")).rejects.toThrow("halted");
      expect(hits).toBe(before);
    } finally { g.uninstall(); }
  });

  test("in-flight reservations count: concurrent requests beyond the cap are refused, total never exceeds it", async () => {
    const cap = 2 * reservationFor(200) + 10;
    const g = installSpendGuard({ cap, matchPrefix: base });
    try {
      const rs = await Promise.allSettled([ask("slow"), ask("slow"), ask("slow")]);
      expect(rs.filter((r) => r.status === "fulfilled")).toHaveLength(2);
      expect(rs.filter((r) => r.status === "rejected")).toHaveLength(1);
      expect(hits).toBe(2);
      expect(g.state.charged + g.state.reserved).toBeLessThanOrEqual(cap);
    } finally { g.uninstall(); }
  });

  test("requests that do not go to the gateway are untouched", async () => {
    const g = installSpendGuard({ cap: 1, matchPrefix: "http://gateway.invalid/v1" });
    try {
      await ask("ok");                       // different prefix → passes through, not metered
      expect(g.state).toMatchObject({ charged: 0, requests: 0, refused: 0 });
    } finally { g.uninstall(); }
  });

  test("prompt bound is never below the real token count (≥ 1 byte per token) and grows with messages", () => {
    expect(promptBound([{ content: "héllo" }])).toBe(Buffer.byteLength("héllo") + 16 + 64);
    expect(promptBound([{ content: "a" }, { content: "b" }])).toBe(2 + 32 + 64);
  });
});
