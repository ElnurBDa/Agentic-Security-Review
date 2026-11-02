/**
 * Offline test kit: a scripted LLM (canned output per role, in call order) and fixture case packets.
 * Unlike llm/mock.ts (a heuristic "plausible analyst"), the script states exactly what each role
 * says, so a test pins down how the runner/strategies TREAT that output.
 */
import type { CasePacket } from "../src/evidence.ts";
import type { Caps, Role, StrategyContext } from "../src/core/types.ts";
import type { LlmClient, CompleteOpts, CompleteResult } from "../src/llm/types.ts";
import { makeStrategyContext, type CodeFetcher } from "../src/core/context.ts";
import { DEFAULT_CAPS, makeDefaultConfig } from "../src/core/models.ts";

/** A role's reply: a JSON-able object, a raw string, a list consumed in call order, or a function. */
export type Reply = unknown | ((call: number, opts: CompleteOpts) => unknown | Promise<unknown>);
export type Script = Partial<Record<Role, Reply | Reply[]>>;

export class ScriptedLlm implements LlmClient {
  readonly name: string;
  calls = 0;
  readonly seen: CompleteOpts[] = [];
  constructor(private role: Role, private reply: Reply | Reply[]) { this.name = `scripted:${role}`; }
  async complete(opts: CompleteOpts): Promise<CompleteResult> {
    const i = this.calls++;
    this.seen.push(opts);
    const r = Array.isArray(this.reply) ? this.reply[Math.min(i, this.reply.length - 1)] : this.reply;
    const v = typeof r === "function" ? await (r as (c: number, o: CompleteOpts) => unknown)(i, opts) : r;
    const text = typeof v === "string" ? v : JSON.stringify(v);
    return { text, usage: { promptTokens: 100, completionTokens: 50, totalTokens: 150 } };
  }
}

export function makeCase(over: Partial<CasePacket> = {}): CasePacket {
  return {
    findingId: "00000000-0000-0000-0000-000000000001",
    severity: "medium", category: "SQL Injection", title: "SQL Injection", cwe: "CWE-89",
    sink: "src/db.ts:20", sinkFile: "src/db.ts", sinkLine: 20, traceSteps: 2,
    text: "<untrusted_case_data>\nFinding: SQL Injection\nSINK: src/db.ts:20\n</untrusted_case_data>",
    windows: [{ file: "src/db.ts", fromLine: 8, toLine: 32 }],
    traceLocations: [{ file: "src/api.ts", line: 5 }, { file: "src/db.ts", line: 20 }],
    evidenceMode: "fetched",
    hasHumanVerdict: false,
    stale: false,
    provenance: {
      revision: { status: "pinned", requestedRef: "abc1234", resolvedSha: "abc1234", basis: "scan.commitSha recorded at ingest" },
      windows: [{ file: "src/db.ts", fromLine: 8, toLine: 32, resolvedSha: "abc1234", pathResolution: "exact", snippetMatch: "exact" }],
      missing: [], traces: 1,
    },
    traceNodes: [{ role: "source", file: "src/api.ts", line: 5 }, { role: "sink", file: "src/db.ts", line: 20 }],
    ...over,
  };
}

/** A context whose every role answers from `script`. Unscripted roles fail loudly. */
export function scriptedCtx(script: Script, o: { case?: CasePacket; caps?: Partial<Caps>; fetcher?: CodeFetcher } = {}) {
  const clients = new Map<Role, ScriptedLlm>();
  const { ctx, tb, cost } = makeStrategyContext({
    case: o.case ?? makeCase(),
    config: makeDefaultConfig(),
    caps: { ...DEFAULT_CAPS, ...(o.caps ?? {}) },
    fetcher: o.fetcher,
    resolveClient: (role) => {
      if (!(role in script)) throw new Error(`test script has no reply for role "${role}"`);
      let c = clients.get(role);
      if (!c) { c = new ScriptedLlm(role, script[role]!); clients.set(role, c); }
      return { client: c, model: { provider: "mock" } };
    },
  });
  return { ctx: ctx as StrategyContext, tb, cost, clients };
}

export const verdict = (outcome: string, citations: unknown[] = [{ file: "src/db.ts", line: 20, note: "sink" }], confidence = 0.9) =>
  ({ outcome, confidence, citations, reasoning: `scripted ${outcome}` });
export const stance = (s: string, citations: unknown[] = [{ file: "src/db.ts", line: 20 }], confidence = 0.9) =>
  ({ stance: s, confidence, citations, reasoning: `scripted ${s}` });
