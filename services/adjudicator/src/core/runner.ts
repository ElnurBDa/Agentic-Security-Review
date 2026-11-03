/**
 * The runner — the security boundary. It wraps ANY strategy and enforces the CONSTANT invariants
 * the strategy is not trusted to: a TP/FP needs a GROUNDED citation (file+line inside a delivered
 * code window, or next to a stored trace node when no source was fetched) else it is downgraded to
 * inconclusive; cap breaches surface as inconclusive; a CRITICAL true-positive always escalates to a
 * human. Persistence is a function of opts: experiment batches write ONLY to strategy_result, never
 * the production verdict table (critique); a production write never lands over a human verdict.
 */
import { mkdir, writeFile } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { writeStrategyResult, writeVerdict } from "@agentic-security-review/ingestion/queries";
import { buildCase, defaultSourceClient, makeFetcher, normalizePath, type BuildDeps, type CasePacket } from "../evidence.ts";
import { citationsTrusted } from "../provenance.ts";
import { isCommitted, type Outcome } from "../agents/schema.ts";
import { SNIPPET_LINE_TOLERANCE } from "./grounding.ts";
import { decideFromLedger, EvidenceRegistry, persistableLedger, type Ledger } from "./ledger.ts";
import { getStrategy } from "../strategies/index.ts";
import { makeStrategyContext } from "./context.ts";
import { DEFAULT_CAPS, makeDefaultConfig } from "./models.ts";
import { CapExceeded, type Caps, type StrategyConfig, type StrategyContext, type StrategyResult } from "./types.ts";

export interface SafeVerdict {
  findingId: string; strategy: string;
  outcome: Outcome;
  confidence: number; citations: any[]; reasoning: string;
  signals: Record<string, unknown>;
  cost: { calls: number; tokens: number; ms: number; fetches: number };
  escalateHuman: boolean; transcriptRef?: string; error?: string;
  writeSkipped?: string;
}

export { SNIPPET_LINE_TOLERANCE };

/** Citations that are actually grounded. Every citation must name a file AND a line:
 *  · source fetched → the line must fall inside a DELIVERED code window of that file;
 *  · snippet-only (no window at all) → the line must be within SNIPPET_LINE_TOLERANCE of a stored
 *    trace node of that file (what the model was actually shown) — never "anywhere in the sink file".
 *  A citation to a file/line the model never saw does NOT count. */
export function groundedCitations(cits: any[], ctx: Pick<StrategyContext, "deliveredWindows" | "case">): any[] {
  const windows = ctx.deliveredWindows
    .map((w) => ({ file: normalizePath(w.file), from: w.fromLine, to: w.toLine }))
    .filter((w) => !!w.file);
  const traceLocs = ctx.case.traceLocations ?? [];
  return cits.filter((c) => {
    const f = normalizePath(c?.file);
    const line = Number(c?.line);
    if (!f || !Number.isFinite(line) || line < 1) return false;
    if (windows.length) return windows.some((w) => w.file === f && line >= w.from && line <= w.to);
    return traceLocs.some((n) => n.file === f && Math.abs(n.line - line) <= SNIPPET_LINE_TOLERANCE);
  });
}

/** What a production write (`run --write`) may persist. Pure, so it is unit-tested.
 *  · never write over a non-superseded human verdict; never write on a stale finding;
 *  · a TP/FP whose cited windows are not verifiable (not the pinned scanned commit and not an exact
 *    match of the scanner's own snippet) is recorded as inconclusive — no silent revision switch;
 *  · a TP/FP grounded only in scan-time snippets (no fetched source) is not committed — it is
 *    recorded as inconclusive (decision: snippet-only evidence never supports a production verdict);
 *  · a critical TP is held as `pending` for a human. */
/** Reason returned when a finding already carries a current human verdict. The AI assessment is still
 *  computed; under a job it is kept as a SUPERSEDED row for display (see services/adjudicator product
 *  job executor + finalizeJob), while the human verdict stays authoritative. */
export const HUMAN_VERDICT_SKIP = "human verdict exists — adjudicator never writes over it";

export function productionWrite(
  sv: Pick<SafeVerdict, "outcome" | "escalateHuman" | "reasoning" | "citations"> & { signals?: Record<string, any> },
  c: Pick<CasePacket, "hasHumanVerdict" | "evidenceMode" | "stale" | "provenance"> & { findingClass?: string },
): { write: false; reason: string } | { write: true; outcome: Outcome | "pending"; reasoning: string } {
  if (c.hasHumanVerdict) return { write: false, reason: HUMAN_VERDICT_SKIP };
  if (c.stale) return { write: false, reason: "stale finding — absent from the latest scan of every source; re-scan before adjudicating" };
  if (sv.escalateHuman) return { write: true, outcome: "pending", reasoning: `[CRITICAL TP — held for human PoC] ${sv.reasoning}` };
  // SCA: a dependency CVE is closed only when the scanner is shown WRONG (not in what ships) — never
  // because reachability could not be shown (assessment §9).
  if (c.findingClass === "sca" && sv.outcome === "refuted_fp" && sv.signals?.sca?.validity !== "not-present") {
    return { write: true, outcome: "inconclusive", reasoning: `[SCA: no evidence the vulnerable version is absent — absence of reachability evidence never closes a CVE] ${sv.reasoning}` };
  }
  if (isCommitted(sv.outcome)) {
    if (c.evidenceMode === "snippet-only") {
      return { write: true, outcome: "inconclusive", reasoning: `[snippet-only evidence — would-be ${sv.outcome}; source not fetched] ${sv.reasoning}` };
    }
    if (!citationsTrusted(sv.citations, c.provenance, normalizePath)) {
      return { write: true, outcome: "inconclusive", reasoning: `[revision-unverified — would-be ${sv.outcome}; cited code is neither the pinned scanned commit nor an exact match of the scan-time snippet (${c.provenance.revision.status})] ${sv.reasoning}` };
    }
  }
  return { write: true, outcome: sv.outcome, reasoning: sv.reasoning };
}

async function saveTranscript(dir: string, key: string, findingId: string, repeat: number, data: unknown): Promise<string> {
  const p = resolve(join(dir, `${key}__${findingId}__${repeat}.json`));
  await mkdir(dirname(p), { recursive: true });
  await writeFile(p, JSON.stringify(data, null, 2));
  return `file://${p}`;
}

export async function runCore(strategyKey: string, ctx: StrategyContext): Promise<Omit<SafeVerdict, "transcriptRef">> {
  const strat = getStrategy(strategyKey);
  let result: StrategyResult; let error: string | undefined;
  try {
    result = await strat.run(ctx);
  } catch (e) {
    error = e instanceof Error ? e.message : String(e);
    const why = e instanceof CapExceeded ? `budget: ${e.cap}` : `error: ${error}`;
    result = { outcome: "inconclusive", confidence: 0.2, citations: [], reasoning: why };
    ctx.note("abort", why);
  }
  let outcome = result.outcome;
  let citations = result.citations;
  // Evidence-ledger strategies: the outcome may not exceed what the verified evidence allows.
  // Recomputed here (pure, no LLM) rather than trusting the strategy's own summary.
  const ledger = result.signals?.ledger;
  if (ledger instanceof Object && (ledger as Ledger).registry instanceof EvidenceRegistry) {
    const allowed = decideFromLedger(ledger as Ledger);
    if (outcome !== "inconclusive" && outcome !== allowed.outcome) {
      ctx.note("ledger-cap", { claimed: outcome, allowed: allowed.outcome, reasons: allowed.reasons });
      outcome = "inconclusive";
    }
    result.signals = { ...result.signals, ledger: persistableLedger(ledger as Ledger), ledgerAllowed: allowed.outcome };
  }
  if (isCommitted(outcome)) {
    const grounded = groundedCitations(result.citations, ctx);
    if (grounded.length === 0) {
      ctx.note("downgrade", "no grounded citation → inconclusive");
      outcome = "inconclusive";
    } else {
      citations = grounded; // persist ONLY the grounded citations as the verdict's evidence
    }
  }
  const escalateHuman = outcome === "supported_tp" && ctx.case.severity === "critical";
  if (escalateHuman) ctx.note("escalate", "critical TP → human");
  return {
    findingId: ctx.case.findingId, strategy: strategyKey, outcome,
    confidence: result.confidence, citations, reasoning: result.reasoning,
    signals: { ...(result.signals ?? {}), escalateHuman }, cost: { ...ctx.cost }, escalateHuman, error,
  };
}

export interface RunOptions {
  config?: Partial<StrategyConfig>;
  experimentId?: string;         // → strategy_result ONLY (never the production verdict table)
  label?: string;                // name persisted for this cell (a variant, e.g. "c1-tiered@gated"); default = strategy key
  write?: boolean;               // → a production verdict (when no experimentId)
  transcriptDir?: string;
}

const mergeCaps = (meta?: Partial<Caps>): Caps => ({ ...DEFAULT_CAPS, ...(meta ?? {}) });
const serializableConfig = (c: StrategyConfig) => ({ rounds: c.rounds, panelK: c.panelK, samples: c.samples, repeat: c.repeat, extra: c.extra });
/** Never persist a connection's API key: strip it from role models before they go to a DB row. */
const redactRoleModels = (rm: StrategyConfig["roleModels"]) =>
  Object.fromEntries(Object.entries(rm).map(([role, m]) => [role, m ? (({ apiKey, ...rest }) => rest)(m) : m]));

export interface AdjudicateDeps extends BuildDeps {}

/** "auto" = the class-appropriate default: SCA → sca-validity (dependency evidence path),
 *  everything else → now-blind-neutral (until the held-out evaluation picks a default). */
export function resolveStrategyKey(key: string, c: Pick<CasePacket, "findingClass">): string {
  if (key !== "auto") return key;
  return c.findingClass === "sca" ? "sca-validity" : "now-blind-neutral";
}

export async function adjudicateFinding(findingId: string, strategyKey: string, opts: RunOptions = {}, deps: AdjudicateDeps = {}): Promise<SafeVerdict | null> {
  const src = "source" in deps ? deps.source : defaultSourceClient();
  const c = await buildCase(findingId, { ...deps, source: src });
  if (!c) return null;
  strategyKey = resolveStrategyKey(strategyKey, c);
  const strat = getStrategy(strategyKey);
  const caps = mergeCaps(strat.meta.caps);
  const config = makeDefaultConfig(opts.config);
  // clamp fan-out to the caps so a hostile config can't run unbounded (maxCalls is the backstop)
  config.rounds = Math.max(1, Math.min(config.rounds, caps.maxRounds));
  config.panelK = Math.max(1, Math.min(config.panelK, 9));
  config.samples = Math.max(1, Math.min(config.samples, 15));
  // same revision as the case; every later window's provenance lands in c.provenance
  const gl = makeFetcher(src, c);
  const fetcher = gl ? async (req: { file: string; line?: number; radius?: number }) => {
    const w = await gl(req); return w ? { file: w.file, fromLine: w.fromLine, toLine: w.toLine, text: w.text ?? "" } : null;
  } : undefined;

  const { ctx, tb } = makeStrategyContext({ case: c, config, caps, fetcher });
  const sv = await runCore(strategyKey, ctx);
  const label = opts.label ?? strategyKey;
  sv.strategy = label;
  sv.signals.provenance = provenanceSummary(c, sv.citations);
  const w = opts.write && !opts.experimentId ? productionWrite(sv, c) : undefined;
  if (w && !w.write) ctx.note("write-skipped", w.reason);
  const tref = await saveTranscript(opts.transcriptDir ?? "./data/transcripts", label, findingId, config.repeat, tb.toJSON());

  if (opts.experimentId) {
    await writeStrategyResult({
      batchLabel: opts.experimentId, findingId, strategy: label, repeat: config.repeat,
      config: serializableConfig(config), model: { roleModels: redactRoleModels(config.roleModels) } as Record<string, unknown>,
      outcome: sv.outcome, confidence: sv.confidence, reasoning: sv.reasoning,
      citations: sv.citations, signals: sv.signals, transcriptRef: tref,
      latencyMs: sv.cost.ms, llmCalls: sv.cost.calls, tokens: sv.cost.tokens, error: sv.error,
    });
  } else if (w) {
    if (!w.write) return { ...sv, transcriptRef: tref, writeSkipped: w.reason };
    await writeVerdict({
      findingId, outcome: w.outcome, decidedBy: "adjudicator",
      confidence: sv.confidence, reasoning: w.reasoning,
      evidence: sv.citations, transcriptRef: tref,
      commitSha: c.provenance.revision.resolvedSha, // the commit the evidence was READ at (status in provenance)
      provenance: { ...c.provenance, strategy: label, model: redactRoleModels(config.roleModels) } as Record<string, unknown>,
    });
  }
  return { ...sv, transcriptRef: tref };
}

/** Compact provenance for strategy_result.signals: what revision, how trustworthy the cited windows were. */
export function provenanceSummary(c: Pick<CasePacket, "provenance" | "stale">, citations: { file: string; line?: number }[]) {
  const p = c.provenance;
  return {
    status: p.revision.status, resolvedSha: p.revision.resolvedSha, basis: p.revision.basis,
    windows: p.windows.length, missing: p.missing.length, traces: p.traces,
    snippetMatch: p.windows.map((w) => w.snippetMatch),
    citationsTrusted: citationsTrusted(citations, p, normalizePath),
    stale: c.stale,
  };
}
