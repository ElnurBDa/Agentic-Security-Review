/**
 * Analyst workspace — the read model for one finding, assembled from what the Hypothesis Base
 * actually holds, and the hand-off summary built from it. Pure (no I/O), so every provenance case
 * is unit-tested.
 *
 * Four things are kept apart and labelled as such: the scanner's claim (observations, traces with
 * scan-time snippets), AI assessments (agent verdicts — advisory), human decisions (analyst or
 * imported scanner audit state) and source code fetched now (its own endpoint, with the revision it
 * was read at). Experiment results (strategy_result) and ground-truth labels are never read here.
 * Repository content and scanner text are untrusted data: returned as plain strings, never markup.
 */
import { isAnalystDecision, legacySourceState } from "./db/queries.ts";
import type { ObservationSourceState } from "./db/schema.ts";

/** How a source-tool triage state reads to an analyst. Suppression and waivers are scanner state:
 *  neither a false-positive assessment nor (without explicit source semantics) accepted risk. */
export function sourceStateLabel(s: ObservationSourceState): { kind: "risk_accepted" | "waived" | "suppressed"; label: string } | null {
  if (s.riskAccepted) return { kind: "risk_accepted", label: `Risk accepted at source${s.waiverReason || s.suppressionReason ? `: ${s.waiverReason ?? s.suppressionReason}` : " (no reason recorded)"}` };
  if (s.waived) return { kind: "waived", label: `Policy waiver at source — ${s.waiverReason ? `reason: ${s.waiverReason}` : "reason unknown"}; not verified as an accepted-risk decision` };
  if (s.suppressed) return { kind: "suppressed", label: `Suppressed at source — ${s.suppressionReason ? `reason: ${s.suppressionReason}` : "reason unknown"}` };
  return null;
}
export const SOURCE_STATE_NOTE = "Scanner state only — not a false-positive assessment and not a human decision.";

const RAW_LIMIT = 20_000;

export const OUTCOME_LABEL: Record<string, string> = {
  supported_tp: "Valid vulnerability",
  hardening: "Valid weakness — not exploitable as deployed",
  refuted_fp: "False positive",
  inconclusive: "Needs investigation — insufficient evidence",
  pending: "Pending human review",
};
export const RESOLUTION_LABEL: Record<string, string> = {
  remediate: "Remediate", accepted_risk: "Accepted risk", deferred: "Deferred", wont_fix: "Won't fix",
};

/** What a source-evidence provider returns for GET /api/findings/:id/source (code read NOW, at a stated revision). */
export interface SourceEvidence {
  available: boolean;
  reason?: string;
  fixture?: boolean;
  revision: { status: "pinned" | "inferred" | "unpinned" | "snippet-only"; requestedRef: string; resolvedSha?: string; basis: string };
  scannedCommit: string | null;
  /** true = the code shown IS the scanned commit; false = another revision; null = scanned commit unknown. */
  sameAsScanned: boolean | null;
  windows: { file: string; fromLine: number; toLine: number; text: string; snippetMatch: string; pathResolution: string; blobId?: string }[];
  missing: { file: string; reason: string; detail?: string }[];
}
export type SourceEvidenceProvider = (findingId: string) => Promise<SourceEvidence | null>;

type Detail = NonNullable<Awaited<ReturnType<typeof import("./db/queries.ts").findingDetail>>>;
type V = Detail["verdicts"][number];

const short = (s?: string | null) => (s ? s.slice(0, 12) : null);

function rawJson(raw: unknown): { raw: string | null; rawTruncated: boolean } {
  if (raw == null) return { raw: null, rawTruncated: false };
  const s = JSON.stringify(raw, null, 2);
  return s.length > RAW_LIMIT ? { raw: s.slice(0, RAW_LIMIT), rawTruncated: true } : { raw: s, rawTruncated: false };
}

/** Limitations of an AI assessment, derived from its stored provenance — shown next to it. */
export function assessmentLimitations(v: Pick<V, "outcome" | "commitSha" | "provenance" | "evidence">, scannedCommit: string | null): string[] {
  const p = (v.provenance ?? {}) as any;
  const out: string[] = [];
  const rev = p.revision as { status?: string; basis?: string; resolvedSha?: string } | undefined;
  if (!rev) out.push("Evidence provenance was not recorded for this assessment.");
  else if (rev.status === "snippet-only") out.push("No source code was fetched — the assessment saw only the scanner's scan-time snippets.");
  else if (rev.status === "unpinned") out.push(`Code was read at the branch tip, not the scanned revision (${rev.basis ?? "unpinned"}).`);
  else if (rev.status === "inferred") out.push(`Revision was inferred, not recorded by the scan (${rev.basis ?? "inferred"}).`);
  const evSha = v.commitSha ?? rev?.resolvedSha ?? null;
  if (evSha && scannedCommit && !sameSha(evSha, scannedCommit)) out.push(`Evidence commit ${short(evSha)} differs from the latest scanned commit ${short(scannedCommit)}.`);
  for (const w of (p.windows ?? []) as any[]) {
    if (w.snippetMatch === "mismatch") out.push(`${w.file}:${w.fromLine}-${w.toLine} differs from the scanner's snippet — the code changed since the scan.`);
    else if (w.snippetMatch === "fuzzy") out.push(`${w.file}:${w.fromLine}-${w.toLine} partly differs from the scanner's snippet.`);
  }
  for (const m of (p.missing ?? []) as any[]) out.push(`Not available to the assessment: ${m.file} (${m.reason}).`);
  if (v.outcome === "inconclusive" || v.outcome === "pending") out.push("The assessment did not commit to an outcome — a human decision is required.");
  if (!(v.evidence ?? []).length) out.push("No grounded code citation.");
  return [...new Set(out)];
}

const sameSha = (a: string, b: string) => a.startsWith(b) || b.startsWith(a);

function modelOf(p: any): { label: string; mock: boolean } {
  const m = p?.model as Record<string, { provider?: string; model?: string }> | undefined;
  const entries = m && typeof m === "object" ? Object.values(m).filter((x) => x && typeof x === "object") : [];
  if (!entries.length) return { label: "not recorded", mock: false };
  const names = [...new Set(entries.map((x) => `${x.provider ?? "?"}/${x.model ?? "?"}`))];
  return { label: names.join(", "), mock: entries.some((x) => x.provider === "mock") };
}

export function buildWorkspace(f: Detail, o: { stale: boolean }) {
  const meta = (f.repository?.metadata ?? {}) as Record<string, unknown>;
  const obs = [...f.observations].sort((a, b) => +new Date(b.observedAt) - +new Date(a.observedAt));
  const scans = obs.map((x) => ({
    tool: x.tool?.key ?? null, commitSha: x.scan?.commitSha ?? null, branch: x.scan?.branch ?? null,
    sourceRef: x.scan?.sourceRef ?? null, scannedAt: x.scan?.scannedAt ?? null, ingestedAt: x.scan?.ingestedAt ?? null,
  }));
  const scannedCommit = scans.map((s) => s.commitSha).find(Boolean) ?? null;
  const verdicts = f.verdicts as V[];
  const humans = verdicts.filter((v) => v.decidedBy === "human");
  const currentRow = humans.find((v) => !v.superseded) ?? null;
  // a pre-design rule suppression/waiver row is scanner state, not a decision (kept, never rewritten)
  const current = currentRow && !legacySourceState(currentRow) ? currentRow : null;
  const ai = verdicts.filter((v) => v.decidedBy !== "human");

  const humanView = (v: V) => {
    const analyst = isAnalystDecision(v);
    const p = (v.provenance ?? {}) as Record<string, unknown>;
    return {
      id: v.id, outcome: v.outcome, outcomeLabel: OUTCOME_LABEL[v.outcome] ?? v.outcome,
      resolution: v.resolution, resolutionLabel: v.resolution ? RESOLUTION_LABEL[v.resolution] : null,
      origin: analyst ? "analyst" as const : "import" as const,
      actor: v.actor ?? (analyst ? null : "import (scanner audit state)"),
      // an imported "FP" that is really a suppression / waiver is ACCEPTED RISK, not proof the finding is false
      legacySourceState: legacySourceState(v),
      rationale: v.reasoning, evidence: v.evidence ?? [], commitSha: v.commitSha,
      current: !v.superseded, notApplied: typeof p.notApplied === "string" ? p.notApplied : null,
      createdAt: v.createdAt,
    };
  };

  const seen = new Set<string>();
  const traces = obs.flatMap((x) => x.codeFlows.map((c) => ({ tool: x.tool?.key ?? null, nodes: c.nodes })))
    .filter((t) => t.nodes.length)
    .sort((a, b) => b.nodes.length - a.nodes.length)
    .filter((t) => { const k = JSON.stringify(t.nodes.map((n) => [n.file, n.line])); if (seen.has(k)) return false; seen.add(k); return true; })
    .slice(0, 5);

  return {
    finding: {
      id: f.id, title: f.title, findingClass: f.findingClass, severity: f.normalizedSeverity, cwe: f.primaryCwe,
      category: f.category, primaryLocation: f.primaryLocation, lifecycleStatus: f.lifecycleStatus,
      firstSeenAt: f.firstSeenAt, lastSeenAt: f.lastSeenAt, fingerprint: f.fingerprint,
    },
    repository: {
      id: f.repositoryId, path: f.repository?.pathWithNamespace ?? null, url: f.repository?.url ?? null,
      defaultBranch: f.repository?.defaultBranch ?? null, fixture: meta.fixture === true,
      gitlabMapped: meta.gitlabProjectId != null,
    },
    stale: o.stale,
    revision: {
      scannedCommit, scannedBranch: scans.find((s) => s.branch)?.branch ?? null,
      note: scannedCommit ? null : "No scan of this finding recorded the commit it analysed — code shown later may not be the scanned version.",
      scans,
    },
    scannerFindings: obs.map((x) => ({
      observationId: x.id, tool: x.tool?.key ?? null, toolRuleId: x.toolRuleId, toolFindingId: x.toolFindingId,
      severityRaw: x.severityRaw, confidenceRaw: x.confidenceRaw, message: x.message, location: x.location,
      observedAt: x.observedAt, commitSha: x.scan?.commitSha ?? null, branch: x.scan?.branch ?? null,
      vulnerability: x.vulnerability ? { externalId: x.vulnerability.externalId, cvssScore: x.vulnerability.cvssScore, cvssVector: x.vulnerability.cvssVector, summary: x.vulnerability.summary } : null,
      ...rawJson(x.raw),
    })),
    traces,
    aiAssessments: ai.map((v) => {
      const p = (v.provenance ?? {}) as any;
      const model = modelOf(p);
      return {
        id: v.id, decidedBy: v.decidedBy, outcome: v.outcome, outcomeLabel: OUTCOME_LABEL[v.outcome] ?? v.outcome,
        confidence: v.confidence, reasoning: v.reasoning, evidence: v.evidence ?? [],
        evidenceCommit: v.commitSha ?? p.revision?.resolvedSha ?? null,
        evidenceRevision: p.revision ? { status: p.revision.status, basis: p.revision.basis } : null,
        windows: (p.windows ?? []).map((w: any) => ({ file: w.file, fromLine: w.fromLine, toLine: w.toLine, snippetMatch: w.snippetMatch, resolvedSha: w.resolvedSha })),
        missing: p.missing ?? [],
        strategy: p.strategy ?? null, model: model.label, mock: model.mock,
        counterevidence: Array.isArray(p.ledger?.challenges) ? p.ledger.challenges : null,
        transcriptStored: !!v.transcriptRef, jobId: typeof p.jobId === "string" ? p.jobId : null,
        superseded: v.superseded, createdAt: v.createdAt,
        limitations: assessmentLimitations(v, scannedCommit),
      };
    }),
    sourceTriage: sourceTriageOf(obs, currentRow),
    decision: current ? humanView(current) : null,
    // the row an analyst decision would supersede (optimistic concurrency) — may be a legacy row
    currentDecisionId: currentRow?.id ?? null,
    history: humans.map(humanView),
    reviewStatus: current ? "decided" : ai.length ? "ai_assessed" : "unreviewed",
  };
}
export type Workspace = ReturnType<typeof buildWorkspace>;

/** Per tool: the latest sighting's triage state as reported, with its reading; plus a legacy row. */
function sourceTriageOf(obsNewestFirst: Detail["observations"], currentRow: V | null) {
  const seen = new Set<string>();
  const out: { tool: string | null; state: ObservationSourceState; kind: string; label: string; note: string; observedAt: Date | null; legacy: boolean }[] = [];
  for (const o of obsNewestFirst) {
    const k = o.tool?.key ?? "?";
    if (seen.has(k)) continue;
    seen.add(k);
    const st = (o as { sourceState?: ObservationSourceState | null }).sourceState;
    const l = st ? sourceStateLabel(st) : null;
    if (st && l) out.push({ tool: o.tool?.key ?? null, state: st, ...l, note: l.kind === "risk_accepted" ? "Recorded as accepted risk by the source tool." : SOURCE_STATE_NOTE, observedAt: o.observedAt, legacy: false });
  }
  const legacy = currentRow ? legacySourceState(currentRow) : null;
  if (legacy && currentRow) {
    const st: ObservationSourceState = legacy === "waived" ? { waived: true } : { suppressed: true };
    out.push({ tool: currentRow.actor?.replace(/^import:/, "") ?? null, state: st, ...sourceStateLabel(st)!, note: `${SOURCE_STATE_NOTE} Imported before design rule as "${currentRow.reasoning}".`, observedAt: currentRow.createdAt, legacy: true });
  }
  return out;
}

/** Next steps for the hand-off, from the workspace state. */
export function nextSteps(w: Workspace): string[] {
  const s: string[] = [];
  const loc = w.finding.primaryLocation;
  const at = loc?.file ? `${loc.file}${loc.line ? `:${loc.line}` : ""}` : "the reported location";
  if (w.stale) s.push("The finding is absent from the latest scan of every source that reported it — confirm whether it was fixed before acting.");
  if (!w.revision.scannedCommit) s.push("Pin future scans to a commit (CI `commit=$CI_COMMIT_SHA`) so evidence can be verified against the scanned code.");
  const d = w.decision;
  if (w.sourceTriage.some((t) => t.kind !== "risk_accepted")) s.push("The finding is suppressed or waived in a source tool without an accepted-risk record here — confirm the reason with the owner, then record a decision (suppression is not a verdict).");
  if (!d) {
    s.push(w.aiAssessments.length
      ? "Verify the AI assessment against the code at the scanned commit and record a human decision (the AI assessment is advisory)."
      : "Review the scanner finding and its dataflow, then record a human decision.");
    return s;
  }
  switch (d.outcome) {
    case "supported_tp":
    case "hardening":
      if (d.resolution === "remediate" || !d.resolution) s.push(`${d.outcome === "hardening" ? "Add to the hardening backlog" : "Remediate"} at ${at}; re-scan to confirm closure.`);
      if (d.resolution === "accepted_risk") s.push("Record the risk acceptance (owner, expiry) in the risk register — not tracked in agentic-security-review yet.");
      if (d.resolution === "deferred") s.push("Schedule the fix; re-review on the next scan.");
      if (d.resolution === "wont_fix") s.push("Keep the documented reason with the finding; it remains a valid issue.");
      break;
    case "refuted_fp":
      s.push("Mark as not-an-issue in the source scanner manually if required — agentic-security-review does not write back.");
      break;
    case "inconclusive":
      s.push("Gather the missing evidence named in the rationale / limitations, then record a final decision.");
      break;
  }
  return s;
}

/** A fence longer than any backtick run inside `s`, so untrusted text can never close it. */
function fenced(s: string | null | undefined): string {
  const t = (s ?? "").trim() || "(none)";
  const run = Math.max(2, ...[...t.matchAll(/`+/g)].map((m) => m[0].length));
  const f = "`".repeat(run + 1);
  return `${f}text\n${t}\n${f}`;
}
const cell = (s: unknown) => String(s ?? "—").replace(/[|\r\n]+/g, " ").replace(/[<>]/g, (c) => (c === "<" ? "&lt;" : "&gt;")).replace(/@/g, "@​");

/** Markdown hand-off (ticket / chat). Untrusted text (scanner messages, rationales, code) is fenced. */
export function handoffMarkdown(w: Workspace, o: { generatedAt: Date; generatedBy: string }): string {
  const f = w.finding, loc = f.primaryLocation;
  const d = w.decision;
  const lines: string[] = [];
  lines.push(`# Finding hand-off: ${cell(f.title)}`, "");
  if (w.repository.fixture) lines.push("> **FIXTURE DATA** — this finding comes from a labelled demo fixture, not a live scan.", "");
  lines.push(
    "| | |", "|---|---|",
    `| Repository | ${cell(w.repository.path)} |`,
    `| Scanned commit | ${cell(w.revision.scannedCommit ?? "unknown — not recorded by the scan")}${w.revision.scannedBranch ? ` (branch ${cell(w.revision.scannedBranch)})` : ""} |`,
    `| Severity / class | ${cell(f.severity)} / ${cell(f.findingClass)} |`,
    `| CWE / category | ${cell(f.cwe)} / ${cell(f.category)} |`,
    `| Location | ${cell(loc?.file ? `${loc.file}${loc.line ? `:${loc.line}` : ""}` : loc?.purl ?? "—")} |`,
    `| Sources | ${cell([...new Set(w.scannerFindings.map((s) => s.tool))].join(", "))} |`,
    `| Review status | ${cell(d ? `Decided (${d.origin === "analyst" ? "analyst" : "imported from scanner"})` : w.reviewStatus === "ai_assessed" ? "AI-assessed — awaiting human decision" : "Unreviewed")} |`,
    `| Finding id | ${cell(f.id)} |`,
  );
  if (w.stale) lines.push("", "> **Stale:** absent from the latest scan of every source that reported it.");
  if (w.sourceTriage.length) {
    lines.push("", "## Source triage state (scanner state, not a decision)");
    for (const t of w.sourceTriage) lines.push(`- ${cell(t.tool ?? "scanner")}: ${cell(t.label)}${t.legacy ? " (legacy import)" : ""}`);
  }
  lines.push("", "## Human decision");
  if (d) {
    lines.push(`- **${cell(d.outcomeLabel)}**${d.resolutionLabel ? ` — ${cell(d.resolutionLabel)}` : ""}`,
      `- By ${cell(d.actor)} at ${new Date(d.createdAt).toISOString()}${d.commitSha ? ` · reviewed commit ${cell(d.commitSha)}` : ""}`);
    if (d.evidence.length) lines.push(`- Evidence: ${d.evidence.map((e) => `\`${cell(e.file)}${e.line ? `:${e.line}` : ""}\``).join(", ")}`);
    lines.push("", "Rationale:", fenced(d.rationale));
  } else lines.push("No human decision recorded.");

  const a = w.aiAssessments[0];
  lines.push("", "## AI assessment (advisory)");
  if (a) {
    lines.push(`- ${cell(a.outcomeLabel)}${a.confidence != null ? ` · confidence ${a.confidence}` : ""} · ${cell(a.decidedBy)}${a.strategy ? ` · ${cell(a.strategy)}` : ""} · model ${cell(a.model)}${a.mock ? " (**MOCK — not a real analysis**)" : ""}`,
      `- Evidence commit: ${cell(a.evidenceCommit ?? "none")}${a.evidenceRevision ? ` (${cell(a.evidenceRevision.status)})` : ""}`);
    if (a.evidence.length) lines.push(`- Cited: ${a.evidence.map((e) => `\`${cell(e.file)}${e.line ? `:${e.line}` : ""}\``).join(", ")}`);
    if (a.limitations.length) lines.push("- Limitations:", ...a.limitations.map((l) => `  - ${cell(l)}`));
    lines.push("", "Reasoning:", fenced(a.reasoning));
  } else lines.push("None.");

  lines.push("", "## Scanner evidence");
  for (const s of w.scannerFindings.slice(0, 3)) {
    lines.push(`- ${cell(s.tool)} rule ${cell(s.toolRuleId)} · raw severity ${cell(s.severityRaw)} · commit ${cell(s.commitSha ?? "unknown")}`);
  }
  const msg = w.scannerFindings.find((s) => s.message)?.message;
  if (msg) lines.push("", "Scanner message (untrusted):", fenced(msg));
  const t = w.traces[0];
  if (t) lines.push("", `Dataflow (${t.nodes.length} steps, scan-time):`, ...t.nodes.map((n, i) => `${i + 1}. ${cell(n.role)} \`${cell(n.file)}:${n.line ?? "?"}\``));

  lines.push("", "## Proposed next steps", ...nextSteps(w).map((s) => `- ${s}`));
  lines.push("", `_Generated by agentic-security-review for ${cell(o.generatedBy)} at ${o.generatedAt.toISOString()}._`);
  return lines.join("\n") + "\n";
}
