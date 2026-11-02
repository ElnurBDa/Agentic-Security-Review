/**
 * Builds the single object a strategy receives. Call accounting + cap enforcement + transcript
 * logging are INTRINSIC to ctx.llm/ctx.fetchCode (critique #2) — a strategy cannot bypass them.
 */
import type { CasePacket } from "../evidence.ts";
import {
  CapExceeded, type Caps, type Cost, type FetchRequest, type FetchResult,
  type Role, type RoleCompleteOpts, type StrategyConfig, type StrategyContext,
} from "./types.ts";
import { resolveRoleClient } from "./models.ts";
import { TranscriptBuilder } from "./transcript.ts";
import { estimateTokens } from "../llm/types.ts";

export type CodeFetcher = (req: FetchRequest) => Promise<FetchResult | null>;

export function makeStrategyContext(args: {
  case: CasePacket; config: StrategyConfig; caps: Caps; fetcher?: CodeFetcher;
  /** Test seam: replaces role→client resolution (governance still applies in production). */
  resolveClient?: typeof resolveRoleClient;
}): { ctx: StrategyContext; tb: TranscriptBuilder; cost: Cost } {
  const { case: c, config, caps, fetcher } = args;
  const resolve = args.resolveClient ?? resolveRoleClient;
  const cost: Cost = { calls: 0, tokens: 0, ms: 0, fetches: 0 };
  const tb = new TranscriptBuilder();
  const windows = [...(c.windows ?? [])];
  const start = Date.now();

  const MIN_OUTPUT = 256;
  async function llm(role: Role, opts: RoleCompleteOpts): Promise<string> {
    if (cost.calls >= caps.maxCalls) throw new CapExceeded("maxCalls");
    const elapsed = Date.now() - start;
    if (elapsed >= caps.maxMs) throw new CapExceeded("maxMs");
    // Gate on the OUTGOING prompt too, not just cumulative total (critique): refuse a call that
    // can't fit a minimum reply under the remaining budget — no fabricated floor.
    const promptEst = estimateTokens((opts.system ?? "") + opts.messages.map((m) => m.content).join(" "));
    const room = caps.maxTokens - cost.tokens - promptEst;
    if (room < MIN_OUTPUT) throw new CapExceeded("maxTokens");
    const { client, model } = resolve(role, config);
    const t0 = Date.now();
    const timeoutMs = Math.max(1000, caps.maxMs - elapsed);
    let timer: ReturnType<typeof setTimeout> | undefined;
    let res: Awaited<ReturnType<typeof client.complete>>;
    try {
      res = await Promise.race([
        client.complete({
          system: opts.system, messages: opts.messages, json: opts.json ?? true,
          temperature: opts.temperature ?? model.temperature ?? 0,
          maxTokens: Math.min(opts.maxTokens ?? 4096, room),
        }),
        new Promise<never>((_, rej) => { timer = setTimeout(() => rej(new CapExceeded("maxMs")), timeoutMs); }),
      ]);
    } catch (e) {
      // a timed-out call still cost a request + wall time (and at least its prompt tokens) — meter it
      if (e instanceof CapExceeded) {
        const ms = Date.now() - t0;
        cost.calls += 1; cost.tokens += promptEst; cost.ms += ms;
        tb.add({ role, label: opts.label, model: client.name, input: opts.messages.map((m) => m.content).join("\n").slice(0, 4000), output: "(timed out)", tokens: promptEst, ms });
      }
      throw e;
    } finally {
      clearTimeout(timer);
    }
    const ms = Date.now() - t0;
    cost.calls += 1; cost.tokens += res.usage.totalTokens; cost.ms += ms;
    tb.add({
      role, label: opts.label, model: client.name,
      input: opts.messages.map((m) => m.content).join("\n").slice(0, 4000),
      output: res.text, tokens: res.usage.totalTokens, ms,
    });
    return res.text;
  }

  async function fetchCode(req: FetchRequest): Promise<FetchResult | null> {
    if (!fetcher || cost.fetches >= caps.maxFetches) return null;
    const r = await fetcher(req);
    if (!r) return null;
    let text = r.text, toLine = r.toLine;
    if (Buffer.byteLength(r.text, "utf8") > caps.maxFetchBytes) {
      // truncate on a LINE boundary within the byte budget so recorded toLine matches delivered text
      const lines = r.text.split("\n");
      const kept: string[] = [];
      let bytes = 0, last = r.fromLine - 1;
      for (const ln of lines) {
        const b = Buffer.byteLength(ln + "\n", "utf8");
        if (bytes + b > caps.maxFetchBytes) break;
        kept.push(ln); bytes += b; last += 1;
      }
      text = kept.join("\n"); toLine = Math.max(r.fromLine, last);
    }
    cost.fetches += 1;
    windows.push({ file: r.file, fromLine: r.fromLine, toLine });
    return { file: r.file, fromLine: r.fromLine, toLine, text };
  }

  const ctx: StrategyContext = {
    case: c, config, caps, llm, fetchCode,
    note: (label, data) => tb.note(label, data),
    get cost() { return cost; },
    get transcript() { return tb.all(); },
    get deliveredWindows() { return windows; },
  };
  return { ctx, tb, cost };
}
