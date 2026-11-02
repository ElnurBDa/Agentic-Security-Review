/**
 * Request-level spending guard for paid evaluation batches — the HARD token ceiling.
 *
 * Installed around `fetch` for the LLM gateway only (evaluation runs; production never installs it),
 * below the frozen adjudicator code, so it sees every request whatever a strategy does:
 *
 *  · BEFORE a request is sent it reserves an upper bound of what the request can cost:
 *      prompt bound = UTF-8 bytes of every message (a BPE token is ≥ 1 byte) + per-message template
 *                     overhead, and
 *      output bound = the request's `max_tokens` (which also bounds reasoning tokens on the gateway's
 *                     OpenAI-compatible API; a request without max_tokens is refused).
 *    The request is refused — never sent — unless charged + outstanding reservations + this one ≤ cap.
 *  · AFTER the response it charges the gateway-reported usage: max(total_tokens,
 *    prompt_tokens + completion_tokens) — completion_tokens includes reasoning tokens in the
 *    OpenAI usage schema; `reasoning_tokens` is recorded for the audit. A failed / non-JSON /
 *    usage-less response, a network error or an abort is charged the FULL reservation.
 *  · A response whose completion exceeds the request's max_tokens means the gateway does not enforce
 *    the bound — the guard then refuses every further request (halted) and says so.
 *
 * So the charged total is ≥ what the gateway reports, and never exceeds the cap. Every request is
 * written to a JSONL ledger.
 */
import { appendFileSync, mkdirSync } from "node:fs";
import { dirname } from "node:path";

export interface SpendGuardOptions { cap: number; ledger?: string; matchPrefix: string; perMessageOverhead?: number; fixedOverhead?: number }
export interface SpendState { charged: number; reserved: number; requests: number; refused: number; fullReservationCharges: number; reasoningTokens: number; halted?: string }

export function promptBound(messages: { content?: unknown }[], perMessage = 16, fixed = 64): number {
  let bytes = 0;
  for (const m of messages) bytes += Buffer.byteLength(typeof m.content === "string" ? m.content : JSON.stringify(m.content ?? ""), "utf8") + perMessage;
  return bytes + fixed;
}

export function installSpendGuard(o: SpendGuardOptions): { state: SpendState; uninstall: () => void } {
  const original = globalThis.fetch;
  const state: SpendState = { charged: 0, reserved: 0, requests: 0, refused: 0, fullReservationCharges: 0, reasoningTokens: 0 };
  // Ensure the ledger directory exists before the first append — a fresh deploy has no ./data/spend.
  if (o.ledger) { try { mkdirSync(dirname(o.ledger), { recursive: true }); } catch { /* best-effort; append will surface a real failure */ } }
  const log = (row: Record<string, unknown>) => { if (o.ledger) appendFileSync(o.ledger, JSON.stringify({ t: new Date().toISOString(), ...row }) + "\n"); };

  const guarded = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
    if (!url.startsWith(o.matchPrefix)) return original(input as any, init);
    if (state.halted) { state.refused++; log({ url, refused: state.halted }); throw new Error(`spend guard halted: ${state.halted}`); }

    let body: any;
    try { body = JSON.parse(String(init?.body ?? "")); } catch { state.refused++; throw new Error("spend guard: unparseable request body — refused"); }
    const maxOut = Number(body?.max_tokens);
    if (!Number.isFinite(maxOut) || maxOut <= 0) { state.refused++; throw new Error("spend guard: request without max_tokens cannot be bounded — refused"); }
    const reservation = promptBound(body.messages ?? [], o.perMessageOverhead, o.fixedOverhead) + maxOut;
    if (state.charged + state.reserved + reservation > o.cap) {
      state.refused++;
      log({ url, refused: "cap", reservation, charged: state.charged, reserved: state.reserved, cap: o.cap });
      throw new Error(`spend guard: request refused — charged ${state.charged} + reserved ${state.reserved} + ${reservation} > cap ${o.cap}`);
    }
    state.reserved += reservation; state.requests++;
    let charge = reservation, usage: any, status: number | undefined, note = "full reservation";
    try {
      const res = await original(input as any, init);
      status = res.status;
      if (res.ok) {
        try {
          usage = ((await res.clone().json()) as any)?.usage;
          const p = Number(usage?.prompt_tokens), c = Number(usage?.completion_tokens), t = Number(usage?.total_tokens);
          if (Number.isFinite(p) && Number.isFinite(c)) {
            charge = Math.max(p + c, Number.isFinite(t) ? t : 0); note = "reported usage";
            state.reasoningTokens += Number(usage?.completion_tokens_details?.reasoning_tokens ?? 0) || 0;
            if (c > maxOut) state.halted = `gateway returned ${c} completion tokens for max_tokens ${maxOut} — output bound not enforced`;
          }
        } catch { /* non-JSON: keep the full reservation */ }
      }
      return res;
    } finally {
      if (note !== "reported usage") state.fullReservationCharges++;
      state.reserved -= reservation; state.charged += charge;
      log({ url, model: body.model, status, reservation, charge, note, usage, charged: state.charged, halted: state.halted });
    }
  }) as typeof fetch;

  globalThis.fetch = guarded;
  return { state, uninstall: () => { globalThis.fetch = original; } };
}
