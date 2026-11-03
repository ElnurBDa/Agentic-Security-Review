/**
 * Evidence v3 — turns a finding into a bounded, source-grounded CasePacket WITH provenance.
 *
 * Fetches real code from GitLab (windowed around the sink + dataflow nodes of up to 3 distinct
 * traces) through an injectable SourceClient, at ONE resolved revision (see provenance.ts:
 * pinned → inferred → unpinned → snippet-only). Each delivered window records the commit/blob it
 * came from, how its path resolved, and whether it still matches the scanner's own snippet.
 * Missing files and fetch errors are recorded, never silently replaced by another revision.
 *
 * CasePacket keeps the SINK / CATEGORY / TRACE_STEPS markers. `windows` records every delivered
 * code window (citation grounding); `makeFetcher` powers the bounded ctx.fetchCode at the same
 * revision.
 */
import { findingDetail, isStaleFinding } from "@agentic-security-review/ingestion/queries";
import {
  gitlabSourceClient, resolveRevision, sha256, snippetMatch,
  type EvidenceProvenance, type SourceClient, type WindowProvenance,
} from "./provenance.ts";
import { numberedWindow } from "./window.ts";
import { enclosingJavaMethod } from "./method-window.ts";
import { gatherSca, scaText, type ScaFacts } from "./sca/evidence-sca.ts";

export interface CodeWindow { file: string; fromLine: number; toLine: number; text?: string }
export interface TraceNodeLite { role?: string; file?: string; line?: number; snippet?: string; note?: string }

export interface CasePacket {
  findingId: string;
  severity: string;
  category: string;
  title: string;
  cwe?: string;
  sink: string;
  sinkFile?: string;            // structured (avoids re-parsing "file:line" / Windows drive letters)
  sinkLine?: number;
  traceSteps: number;
  text: string;
  windows: CodeWindow[];
  /** Scan-time trace node locations shown to the model (grounding when no source was fetched). */
  traceLocations: { file: string; line: number }[];
  /** "fetched" = ≥1 real source window delivered; "snippet-only" = only scan-time trace snippets. */
  evidenceMode: "fetched" | "snippet-only";
  /** Scanned commit, ONLY when a scan recorded it. */
  pinnedCommitSha?: string;
  /** Which revision the code was read at, per-window hashes + scan-snippet match, missing files. */
  provenance: EvidenceProvenance;
  /** Absent from the latest scan of every source that reported it → no production verdict. */
  stale: boolean;
  /** A non-superseded human verdict exists → production must never write over it. */
  hasHumanVerdict: boolean;
  // provenance (for disposition write-back + fetching)
  repositoryId?: string;
  findingClass?: string;
  issueInstanceId?: string;     // Fortify InstanceID (SSC audit write-back)
  purl?: string;                // SCA component (IQ waiver)
  cveId?: string;
  gitlabProjectId?: string;
  gitlabRef?: string;           // the ref every fetch uses (resolved sha when known)
  /** Scan-time trace nodes (all included traces) — for snippet matching of later fetches. */
  traceNodes: TraceNodeLite[];
  /** The scanner's own message (untrusted claim — never evidence that verifies anything). */
  scannerMessage?: string;
  /** SCA findings only: dependency facts + computed scanner validity (assessment §9). */
  sca?: ScaFacts;
}

function gitlabToken(): string | undefined {
  return process.env.GITLAB_TOKEN;
}

/** The production source client, or undefined when no GitLab token is configured. */
export function defaultSourceClient(): SourceClient | undefined {
  const token = gitlabToken();
  return token && process.env.GITLAB_URL ? gitlabSourceClient(process.env.GITLAB_URL, token) : undefined;
}

/** Strip build-root / leading markers so FVDL/SARIF paths match GitLab repo paths.
 *  Exported so the runner's citation-grounding uses the SAME normalization (no drift). */
export function normalizePath(p?: string): string | undefined {
  return p?.replace(/\\/g, "/").replace(/^\.?\//, "").trim() || undefined;
}

export type FetchOutcome =
  | { ok: true; window: CodeWindow & { text: string }; prov: WindowProvenance }
  | { ok: false; file: string; reason: "not-found-at-ref" | "fetch-error"; detail?: string };

/** Fetch one windowed region at `ref` (exact path, then with a leading build-root dir stripped —
 *  recorded as such). The window is compared with the scanner's snippets for nodes inside it. */
/** Evidence window shape. Production = the ±12-line radius (absent). "method" = the whole enclosing
 *  Java method (≤ maxLines) united with the radius window, falling back to the radius window alone
 *  when the method cannot be determined — injected ONLY by evaluation runs (benchmark/cli.ts), never
 *  set by production code paths. */
export type Windowing = { mode: "radius" } | { mode: "method"; maxLines: number };

function cutWindow(content: string, path: string, line: number | undefined, radius: number, windowing?: Windowing) {
  if (windowing?.mode !== "method") return { ...numberedWindow(content, line, radius), shape: undefined as string | undefined };
  if (!/\.java$/i.test(path)) return { ...numberedWindow(content, line, radius), shape: "radius-fallback:not-java" };
  const m = enclosingJavaMethod(content, line, windowing.maxLines);
  if (!m.ok) return { ...numberedWindow(content, line, radius), shape: `radius-fallback:${m.reason}` };
  // method ∪ the production window: the method view is a strict SUPERSET of the radius view, so an
  // A→B change can only come from added context, never from context the method cut away
  const base = numberedWindow(content, line, radius);
  const from = Math.min(m.fromLine, base.fromLine), to = Math.max(m.toLine, base.toLine);
  const lines = content.split("\n");
  const text = lines.slice(from - 1, to).map((l, i) => `${from + i}: ${l}`).join("\n");
  return { fromLine: from, toLine: to, text, shape: `method:${m.name}${from < m.fromLine || to > m.toLine ? "+radius" : ""}` };
}

export async function fetchWindowAt(
  src: SourceClient, projectId: string, ref: string, file: string, line: number | undefined,
  nodes: TraceNodeLite[], radius = 12, windowing?: Windowing,
): Promise<FetchOutcome> {
  const path = normalizePath(file);
  if (!path) return { ok: false, file, reason: "not-found-at-ref" };
  let used = path, resolution: WindowProvenance["pathResolution"] = "exact";
  let r = await src.file(projectId, path, ref);
  if (r.status === "missing" && path.includes("/")) {
    const alt = path.split("/").slice(1).join("/");
    const r2 = await src.file(projectId, alt, ref);
    if (r2.status === "ok") { r = r2; used = alt; resolution = "build-root-stripped"; }
  }
  if (r.status === "missing") return { ok: false, file: path, reason: "not-found-at-ref" };
  if (r.status === "error") return { ok: false, file: path, reason: "fetch-error", detail: r.detail };
  const { shape, ...w } = cutWindow(r.content, used, line, radius, windowing);
  const inside = nodes.filter((n) => n.snippet && n.line != null && n.line >= w.fromLine && n.line <= w.toLine
    && [path, used].includes(normalizePath(n.file) ?? ""));
  return {
    ok: true,
    window: { file: used, ...w },
    prov: {
      file: used, fromLine: w.fromLine, toLine: w.toLine,
      resolvedSha: r.commitId ?? (/^[0-9a-f]{7,64}$/i.test(ref) ? ref : undefined),
      blobId: r.blobId, contentSha256: r.contentSha256 ?? sha256(r.content),
      pathResolution: resolution,
      snippetMatch: snippetMatch(w.text, inside.map((n) => n.snippet!)),
      ...(shape ? { shape } : {}),
    },
  };
}

export type CodeFetcher = (req: { file: string; line?: number; radius?: number }) => Promise<CodeWindow | null>;

/** A bounded fetcher bound to the case's resolved revision — the runner wires this into
 *  ctx.fetchCode. Every delivered window's provenance (and every miss) is appended to `prov`. */
export function makeFetcher(src: SourceClient | undefined, c: Pick<CasePacket, "gitlabProjectId" | "gitlabRef" | "traceNodes" | "provenance">): CodeFetcher | undefined {
  if (!src || !c.gitlabProjectId || !c.gitlabRef || c.provenance.revision.status === "snippet-only") return undefined;
  return async (req) => {
    const r = await fetchWindowAt(src, c.gitlabProjectId!, c.gitlabRef!, req.file, req.line, c.traceNodes, req.radius ?? 12);
    if (!r.ok) { c.provenance.missing.push({ file: r.file, reason: r.reason, detail: r.detail }); return null; }
    c.provenance.windows.push(r.prov);
    return r.window;
  };
}

export const UNTRUSTED_TAG = "untrusted_case_data";

/** Wrap the case in an explicit data envelope. Everything inside (scanner text, trace snippets,
 *  repository source and its comments) is untrusted DATA — the role prompts say so. Any copy of
 *  the envelope tag inside the content is defanged so the content cannot close the envelope early.
 *  A mitigation, not a guarantee: the grounding/runner checks remain the enforcement layer. */
export function fenceUntrusted(content: string): string {
  const defanged = content.replace(new RegExp(`<(/?)\\s*${UNTRUSTED_TAG}\\s*>`, "gi"), "&lt;$1" + UNTRUSTED_TAG + "&gt;");
  return `<${UNTRUSTED_TAG}>\n${defanged}\n</${UNTRUSTED_TAG}>`;
}

/** Up to `max` traces, longest first, one per distinct sink. */
export function selectTraces(flows: { nodes?: TraceNodeLite[] }[], max = 3): TraceNodeLite[][] {
  const sorted = flows.map((f) => f.nodes ?? []).filter((n) => n.length).sort((a, b) => b.length - a.length);
  const seen = new Set<string>(), out: TraceNodeLite[][] = [];
  for (const nodes of sorted) {
    const s = nodes[nodes.length - 1]!;
    const k = `${normalizePath(s.file)}:${s.line}`;
    if (seen.has(k)) continue;
    seen.add(k); out.push(nodes);
    if (out.length >= max) break;
  }
  return out;
}

function sourceHeader(p: EvidenceProvenance): string {
  const r = p.revision, sha = r.resolvedSha ? r.resolvedSha.slice(0, 12) : r.requestedRef;
  switch (r.status) {
    case "pinned": return `scanned commit ${sha}`;
    case "inferred": return `commit ${sha} — inferred (${r.basis}); check it against the scan-time snippets`;
    case "unpinned": return `${r.basis} (${sha}); lines may have drifted from scan time`;
    default: return r.basis;
  }
}

export interface BuildDeps {
  source?: SourceClient;
  loadDetail?: (id: string) => Promise<any>;
  isStale?: (id: string) => Promise<boolean>;
  /** Evaluation-only evidence window shape (absent = production ±12 lines). */
  windowing?: Windowing;
}

export async function buildCase(findingId: string, deps: BuildDeps = {}): Promise<CasePacket | null> {
  const load = deps.loadDetail ?? findingDetail;
  const f = await load(findingId);
  if (!f) return null;
  const src = "source" in deps ? deps.source : defaultSourceClient();
  const stale = await (deps.isStale ?? isStaleFinding)(findingId).catch(() => false);

  const obs = (f.observations ?? []) as any[];
  const traces = selectTraces(obs.flatMap((o) => o.codeFlows ?? []));
  const nodes = traces[0] ?? [];
  const allNodes = traces.flat();
  const sinkNode = nodes[nodes.length - 1];
  const primary = f.primaryLocation as any;
  const sinkFile = sinkNode?.file ?? primary?.file ?? "unknown";
  const sinkLine = sinkNode?.line ?? primary?.line;
  const sink = `${sinkFile}:${sinkLine ?? "?"}`;
  const category = f.category ?? f.title;
  const steps = nodes.length;

  const meta = (f.repository?.metadata ?? {}) as any;
  const gitlabProjectId = meta.gitlabProjectId ? String(meta.gitlabProjectId) : undefined;
  // the MOST RECENT sighting decides the revision (observations are otherwise unordered)
  const latest = obs.slice().sort((a, b) => new Date(b.observedAt ?? 0).getTime() - new Date(a.observedAt ?? 0).getTime());
  const scanCommit = latest.map((o) => o.scan?.commitSha as string | undefined).find(Boolean);
  const scanOf = latest[0]?.scan;
  const revision = await resolveRevision(src, gitlabProjectId, {
    scanCommit, branch: scanOf?.branch ?? undefined, defaultBranch: f.repository?.defaultBranch ?? undefined,
    scannedAt: scanOf?.scannedAt ? new Date(scanOf.scannedAt) : undefined,
    ingestedAt: scanOf?.ingestedAt ? new Date(scanOf.ingestedAt) : undefined,
  });
  const ref = revision.resolvedSha ?? revision.requestedRef;
  const provenance: EvidenceProvenance = { revision, windows: [], missing: [], traces: traces.length };

  const tools = [...new Set(obs.map((o) => o.tool?.key).filter(Boolean))].join(", ");
  const scannerMessage: string | undefined = obs.find((o) => o.message)?.message ?? undefined;
  const hasHumanVerdict = ((f.verdicts ?? []) as any[]).some((v) => v.decidedBy === "human" && !v.superseded);
  // provenance for write-back
  const fortifyObs = obs.find((o) => String(o.tool?.key ?? "").startsWith("fortify"));
  const cveId = obs.map((o) => o.vulnerability?.externalId as string | undefined).find((x) => x && /^CVE-/i.test(x))
    ?? obs.find((o) => o.vulnerability?.externalId)?.vulnerability?.externalId ?? undefined;
  const common = {
    findingId, severity: f.normalizedSeverity as string, category, title: f.title as string, cwe: f.primaryCwe ?? undefined,
    pinnedCommitSha: scanCommit, provenance, stale, hasHumanVerdict,
    repositoryId: f.repositoryId, findingClass: f.findingClass, issueInstanceId: fortifyObs?.toolFindingId ?? undefined,
    purl: primary?.purl ?? undefined, cveId, gitlabProjectId, gitlabRef: ref, scannerMessage,
  };

  // SCA: a different evidence path (dependency manifests, advisory, usage) — assessment §9
  if (f.findingClass === "sca") {
    const { facts, windows: scaWindows } = await gatherSca({ src, projectId: gitlabProjectId, ref, provenance, detail: f });
    const missing = provenance.missing.length ? `
Not available at this revision: ${provenance.missing.map((m) => m.file).join(", ")}` : "";
    const scaCase = fenceUntrusted(
`Finding: ${f.title}
CATEGORY: ${category}
Severity: ${f.normalizedSeverity}
Tools: ${tools || "n/a"}
SINK: ${facts.purl ?? sink}
TRACE_STEPS: 0
Message: ${scannerMessage ?? "(none)"}

${scaText(facts, scaWindows, sourceHeader(provenance))}${missing}`);
    return {
      ...common, sink: facts.purl ?? sink, traceSteps: 0, text: scaCase,
      windows: scaWindows, traceLocations: [], traceNodes: [],
      evidenceMode: scaWindows.length ? "fetched" : "snippet-only", sca: facts,
    };
  }

  // candidate locations: primary trace source + sink + passthroughs, other traces' sinks, primary location
  const cands: { file: string; line?: number }[] = [];
  const pushCand = (file?: string, line?: number) => { if (file) cands.push({ file, line }); };
  pushCand(nodes[0]?.file, nodes[0]?.line);
  pushCand(sinkFile, sinkLine);
  for (const n of nodes.slice(1, -1)) if (cands.length < 4) pushCand(n.file, n.line);
  for (const t of traces.slice(1)) { const s = t[t.length - 1]; pushCand(s?.file, s?.line); }
  pushCand(primary?.file, primary?.line);
  const seen = new Set<string>();
  const uniq = cands.filter((c) => { const k = `${c.file}:${c.line}`; if (seen.has(k)) return false; seen.add(k); return true; }).slice(0, 5);

  const windows: (CodeWindow & { text: string })[] = [];
  if (src && gitlabProjectId && revision.status !== "snippet-only") {
    for (const c of uniq) {
      const r = await fetchWindowAt(src, gitlabProjectId, ref, c.file, c.line, allNodes, 12, deps.windowing);
      if (r.ok) { windows.push(r.window); provenance.windows.push(r.prov); }
      else provenance.missing.push({ file: r.file, reason: r.reason, detail: r.detail });
    }
  }

  const traceText = traces.length
    ? traces.map((t, ti) => `${traces.length > 1 ? `Trace ${ti + 1}${ti === 0 ? " (primary)" : ""}:\n` : ""}` +
        t.map((n, i) => `  ${i + 1}. [${n.role}] ${n.file ?? "?"}:${n.line ?? "?"}  ${n.note ?? ""}${n.snippet ? `\n       | ${n.snippet}` : ""}`).join("\n")).join("\n")
    : "(no dataflow trace stored)";
  const sourceText = windows.length
    ? windows.map((w, i) => {
        const p = provenance.windows[i]!;
        const flag = p.snippetMatch === "mismatch" ? " [DIFFERS from the scan-time snippet — code changed since the scan]"
          : p.snippetMatch === "fuzzy" ? " [partly differs from the scan-time snippet]" : "";
        return `--- ${w.file}:${w.fromLine}-${w.toLine}${flag} ---\n${w.text}`;
      }).join("\n\n")
    : "(no source fetched — reason from the trace snippets above)";
  const missingText = provenance.missing.length
    ? `\nNot available at this revision: ${provenance.missing.map((m) => `${m.file} (${m.reason})`).join(", ")}` : "";

  const text = fenceUntrusted(
`Finding: ${f.title}
CATEGORY: ${category}
CWE: ${f.primaryCwe ?? "n/a"}
Severity: ${f.normalizedSeverity}
Tools: ${tools || "n/a"}
SINK: ${sink}
TRACE_STEPS: ${steps}
Message: ${scannerMessage ?? "(none)"}

Dataflow trace (source → sink), with scan-time snippets:
${traceText}

Source fetched around the trace (${sourceHeader(provenance)}):
${sourceText}${missingText}`);

  const traceLocations = allNodes
    .filter((n) => n.file && typeof n.line === "number")
    .map((n) => ({ file: normalizePath(n.file)!, line: n.line as number }))
    .filter((n) => !!n.file);

  return {
    ...common, sink,
    sinkFile: normalizePath(sinkFile), sinkLine: typeof sinkLine === "number" ? sinkLine : undefined,
    traceSteps: steps, text,
    windows, // with text: the evidence registry verifies quoted code against it
    traceLocations,
    evidenceMode: windows.length ? "fetched" : "snippet-only",
    traceNodes: allNodes,
  };
}
