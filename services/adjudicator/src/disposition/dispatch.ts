/**
 * Disposition write-back (Phase 1.5) — turns an adjudicated verdict into an action at the SOURCE
 * of record, or into a human-review item. Routes:
 *
 *   refuted_fp (grounded, not escalated, conf ≥ min) → CLOSE-AT-SOURCE
 *       · Fortify SSC  → AUDIT_ISSUE: set "Analysis = Not an Issue" + SUPPRESS    (POST issues/action)
 *       · Sonatype IQ  → policy waiver for the violation                          (POST policyWaivers)
 *       · OSS (semgrep/gitleaks/trivy) → no server of record → local suppression ledger
 *   supported_tp / escalateHuman / pending        → HUMAN-REVIEW queue
 *   inconclusive                                   → HUMAN-REVIEW queue (needs a person)
 *   hardening (real weakness, not exploitable)     → HARDENING-BACKLOG (never closed at source)
 *
 * Analysis-tag policy (every SSC finding is tagged + commented so the audit view reflects the verdict):
 *   refuted_fp → "Not an Issue" + suppress (the CLOSE above); supported_tp → "Exploitable";
 *   inconclusive → "Suspicious"; hardening → "Bad Practice". The last three are TAG-ONLY writes
 *   (`plan.tagWrite`): they set the Analysis tag + comment but NEVER suppress — the finding stays open
 *   and still goes to its human/backlog route. Only `refuted_fp` ever suppresses (hides) a finding, so
 *   the no-auto-close floor below guards suppression alone; tagging a valid finding hides nothing.
 *
 * SAFETY: dryRun=true (default) builds the EXACT request (incl. a read-only SSC id/revision lookup)
 * and logs it WITHOUT sending. Only dryRun=false issues the write. The runner's invariants already
 * hold here — a refuted_fp reaching this module is grounded (a citation survived). On top of that:
 *   · a finding at or above the no-auto-close severity floor is NEVER closed/suppressed, whatever the
 *     verdict — it goes to a human (default floor: medium, i.e. critical/high/medium; first rollout);
 *     it may still be tagged (e.g. a high TP → "Exploitable"), which does not hide it;
 *   · a live write (close OR tag) is refused unless the target is FULLY resolved: SSC only by exact
 *     instanceId (never file/basename+line), and never with a placeholder id/owner left in the request.
 */
import { appendFile, mkdir } from "node:fs/promises";
import { dirname } from "node:path";
import type { SafeVerdict } from "../core/runner.ts";

const ANALYSIS_TAG_GUID = process.env.SSC_ANALYSIS_TAG_GUID ?? "00000000-0000-4000-8000-000000000001";
const NOT_AN_ISSUE = "Not an Issue";
// Analysis is a LIST tag: the value MUST be set by its lookupIndex via `newCustomTagIndex`, not `textValue`
// (textValue is silently ignored — the action returns 200 but leaves the issue un-audited). Index order on
// this SSC: 0=Not an Issue, 1=Reliability Issue, 2=Bad Practice, 3=Suspicious, 4=Exploitable.
const NOT_AN_ISSUE_INDEX = 0;
// Analysis value for a VALID/unclear finding (tag-only, never suppressed). refuted_fp is handled by the
// close path above (index 0 + suppress), so it is deliberately absent here.
const TAG_FOR: Record<string, { index: number; label: string }> = {
  supported_tp: { index: 4, label: "Exploitable" },
  inconclusive: { index: 3, label: "Suspicious" },
  hardening: { index: 2, label: "Bad Practice" },
};

/** The SSC AUDIT_ISSUE request that sets the Analysis tag (by lookupIndex) + comment; `suppress` only for
 *  a close (refuted_fp). issues[].id/.revision are resolved later by a read-only lookup in execute(). */
function sscAuditRequest(sscBase: string, pvid: number, prov: FindingProvenance, tagIndex: number, suppress: boolean, comment: string) {
  return {
    method: "POST", url: `${sscBase}/projectVersions/${pvid}/issues/action`,
    body: {
      type: "AUDIT_ISSUE",
      values: {
        issues: [{ id: `<resolve by file+line: ${prov.file}:${prov.line}>`, revision: 0 }],
        customTagAudit: [{ customTagGuid: ANALYSIS_TAG_GUID, newCustomTagIndex: tagIndex }],
        ...(suppress ? { suppressed: true } : {}),
        comment,
      },
    },
  };
}

export type Route = "close-at-source" | "human-review" | "hardening-backlog";
export type Source = "fortify-ssc" | "sonatype-iq" | "oss" | "unknown";

export interface FindingProvenance {
  findingId: string;
  title: string;
  severity: string;
  source: Source;
  pvid?: number;            // Fortify project-version id (from scan.sourceRef)
  issueInstanceId?: string; // Fortify issue instance id (tool finding id)
  iqApp?: string;           // Sonatype IQ application public id
  purl?: string;            // component coordinate (SCA)
  cve?: string;             // vulnerability id (SCA)
  tool?: string;            // originating scanner key (OSS)
  file?: string;
  line?: number;
}

export interface DispositionPlan {
  findingId: string;
  route: Route;
  source: Source;
  action: string;                                   // human-readable intent
  reason: string;                                   // why this route
  request?: { method: string; url: string; body: unknown }; // the exact CLOSE-at-source write (suppresses); absent for human-review
  tagWrite?: { method: string; url: string; body: unknown }; // SSC Analysis-tag annotation (never suppresses); set for valid/unclear SSC findings alongside their human/backlog route
  queueItem?: Record<string, unknown>;              // the human-review record
  // How execute() resolves the live SSC issue id/revision. The stored instanceId DOES match SSC's
  // REST issueInstanceId, but SSC has no instanceId *search* (q=… → HTTP 400), so execute() pages
  // the project-version once (cached) and matches in memory — by instanceId, falling back to (file,line).
  resolve?: { pvid: number; file?: string; line?: number; instanceId?: string };
}

/** Tools without a server of record: an FP is "closed" in the local suppression ledger. */
const OSS_TOOLS = new Set(["semgrep", "semgrep oss", "gitleaks", "trivy", "codeql", "gosec", "bandit", "checkov", "eslint-security", "sarif"]);

/** Pull the source-of-record coordinates out of a loaded finding detail. */
export function provenanceOf(detail: any): FindingProvenance {
  const p: FindingProvenance = {
    findingId: detail.id, title: detail.title, severity: detail.normalizedSeverity,
    source: "unknown", file: detail.primaryLocation?.file ?? undefined, line: detail.primaryLocation?.line ?? undefined,
    purl: detail.primaryLocation?.purl ?? undefined,
  };
  for (const o of detail.observations ?? []) {
    const key: string = o.tool?.key ?? "";
    const ref: string = o.scan?.sourceRef ?? "";
    const cve = o.vulnerability?.externalId ?? o.vulnerability?.cve;
    if (cve && !p.cve) p.cve = cve;
    if ((key === "fortify-fpr" || key === "fortify-ssc") && p.source === "unknown") {
      const m = ref.match(/ssc[-:]pv[-/](\d+)/);
      if (m) p.pvid = Number(m[1]);
      p.issueInstanceId = o.toolFindingId ?? p.issueInstanceId;
      p.source = "fortify-ssc";
    } else if (key === "sonatype-iq" && p.source === "unknown") {
      const m = ref.match(/^iq:([^:]+):/);
      if (m) p.iqApp = m[1];
      p.source = "sonatype-iq";
    } else if ((OSS_TOOLS.has(key) || key.startsWith("agentic:")) && p.source === "unknown") {
      p.source = "oss";
      p.tool = key;
    }
  }
  return p;
}

/** Severities ordered most → least severe (matches the normalized_severity enum). */
const SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"] as const;
export type Severity = (typeof SEVERITY_ORDER)[number];
/** Default no-auto-close floor for the first rollout: critical, high AND medium always go to a human. */
export const DEFAULT_NO_AUTO_CLOSE_FLOOR: Severity = "medium";

/** True when `severity` is at or above `floor`. Fails safe: an unknown severity, or an unknown
 *  floor (e.g. a typo on the CLI), is treated as protected. */
export function atOrAboveFloor(severity: string | undefined, floor: Severity): boolean {
  const i = SEVERITY_ORDER.indexOf((severity ?? "") as Severity);
  const f = SEVERITY_ORDER.indexOf(floor);
  return i === -1 || f === -1 || i <= f;
}

/** Pure routing + request-shaping. For Fortify, id/revision are filled in later by a read-only lookup. */
export function planDisposition(
  sv: Pick<SafeVerdict, "findingId" | "outcome" | "confidence" | "escalateHuman" | "reasoning" | "citations">,
  prov: FindingProvenance,
  opts: { minConfidence?: number; sscBase?: string; iqBase?: string; noAutoCloseFloor?: Severity; human?: boolean } = {},
): DispositionPlan {
  // A human decision is authoritative: it bypasses the no-auto-close severity floor and the minimum
  // confidence (both exist to DEFER an AI verdict to a human — who is now the one deciding). The live
  // correctness guard (liveWriteRefusal: an SSC suppress still needs an exact instanceId) is unchanged.
  const minConf = opts.human ? 0 : (opts.minConfidence ?? 0.7);
  const sscBase = opts.sscBase ?? process.env.SSC_URL ?? "https://ssc.example.invalid/api/v1";
  const iqBase = opts.iqBase ?? process.env.IQ_URL ?? "https://iq.example.invalid";
  const floor = opts.noAutoCloseFloor ?? DEFAULT_NO_AUTO_CLOSE_FLOOR;
  const protectedSeverity = !opts.human && atOrAboveFloor(prov.severity, floor);

  // SSC crops long audit comments; keep it to a concise one-liner (first sentence). Full reasoning lives
  // in the adjudicator ledger / strategy_result. Used by every route (the "in any case → comment" rule).
  const firstSentence = (sv.reasoning ?? "").trim().split(/(?<=[.!?])\s+/)[0] ?? "";
  const comment = `Agentic Security Review: ${sv.outcome} (conf ${sv.confidence.toFixed(2)}). ${firstSentence.slice(0, 160)}`;

  // Tag-only SSC annotation (Analysis tag + comment, NEVER suppressed) for a valid/unclear finding. Returns
  // the fields to spread onto the plan; empty off-SSC or for an outcome with no tag (refuted_fp closes instead).
  const tagAnnotation = (outcome: string): Partial<DispositionPlan> => {
    const t = TAG_FOR[outcome];
    if (!t || prov.source !== "fortify-ssc" || !prov.pvid) return {};
    return {
      resolve: { pvid: prov.pvid, file: prov.file, line: prov.line, instanceId: prov.issueInstanceId },
      tagWrite: sscAuditRequest(sscBase, prov.pvid, prov, t.index, false, comment),
    };
  };

  // A real-but-not-exploitable weakness is tracked as backlog, at any severity — never closed/suppressed.
  // On SSC it is still tagged "Bad Practice" (tag-only) so the audit view records the verdict.
  if (sv.outcome === "hardening") {
    const ann = tagAnnotation("hardening");
    return {
      findingId: sv.findingId, route: "hardening-backlog", source: prov.source,
      action: `add to hardening backlog (low priority; not closed at source)${ann.tagWrite ? ` + SSC tag "${TAG_FOR.hardening!.label}"` : ""}`,
      reason: "hardening → backlog",
      queueItem: { findingId: sv.findingId, title: prov.title, severity: prov.severity, source: prov.source, outcome: sv.outcome,
        confidence: sv.confidence, reasoning: sv.reasoning, citations: sv.citations, file: prov.file, line: prov.line, backlog: true },
      ...ann,
    };
  }
  const closable = sv.outcome === "refuted_fp" && !sv.escalateHuman && !protectedSeverity
    && sv.confidence >= minConf && (sv.citations?.length ?? 0) > 0;
  if (!closable) {
    const reason =
      sv.outcome === "supported_tp" ? (sv.escalateHuman ? "critical true-positive → human PoC" : "true-positive → human confirm/fix")
      : sv.outcome === "inconclusive" ? "inconclusive → human adjudication"
      : protectedSeverity ? `refuted_fp on ${prov.severity ?? "unknown"}-severity finding (no auto-close at or above ${floor}) → human confirm`
      : sv.confidence < minConf ? `refuted_fp but confidence ${sv.confidence.toFixed(2)} < ${minConf} → human`
      : "ungrounded → human";
    // A valid TP or an unclear finding is tagged on SSC (Exploitable / Suspicious, tag-only) while still
    // going to a human. A protected/low-conf refuted_fp gets NO SSC write — a human decides severe FPs,
    // and tagging it "Not an Issue" here would understate it.
    const ann: Partial<DispositionPlan> = (sv.outcome === "supported_tp" || sv.outcome === "inconclusive") ? tagAnnotation(sv.outcome) : {};
    return {
      findingId: sv.findingId, route: "human-review", source: prov.source,
      action: `enqueue for human review (${sv.outcome})${ann.tagWrite ? ` + SSC tag "${TAG_FOR[sv.outcome]!.label}"` : ""}`,
      reason,
      queueItem: {
        findingId: sv.findingId, title: prov.title, severity: prov.severity, source: prov.source,
        outcome: sv.outcome, confidence: sv.confidence, reasoning: sv.reasoning,
        citations: sv.citations, file: prov.file, line: prov.line,
      },
      ...ann,
    };
  }

  if (prov.source === "fortify-ssc" && prov.pvid) {
    return {
      findingId: sv.findingId, route: "close-at-source", source: prov.source,
      action: `SSC audit → Analysis="${NOT_AN_ISSUE}" + suppress (pv ${prov.pvid}, instance ${prov.issueInstanceId})`,
      reason: `grounded refuted_fp (conf ${sv.confidence.toFixed(2)})`,
      resolve: { pvid: prov.pvid, file: prov.file, line: prov.line, instanceId: prov.issueInstanceId },
      // issues[].id/.revision resolved by a read-only (file,line) match in execute()
      request: sscAuditRequest(sscBase, prov.pvid, prov, NOT_AN_ISSUE_INDEX, true, comment),
    };
  }
  if (prov.source === "sonatype-iq" && prov.iqApp) {
    return {
      findingId: sv.findingId, route: "close-at-source", source: prov.source,
      action: `IQ policy waiver for ${prov.purl ?? "component"} (${prov.cve ?? "violation"}) in app ${prov.iqApp}`,
      reason: `grounded refuted_fp (conf ${sv.confidence.toFixed(2)})`,
      request: {
        method: "POST",
        // ownerId resolved from app public-id; policyViolationId resolved from the app report in execute()
        url: `${iqBase}/api/v2/policyWaivers/application/<ownerId@app=${prov.iqApp}>`,
        body: { policyViolationId: `<resolved@purl=${prov.purl};cve=${prov.cve}>`, comment, matcherStrategy: "EXACT_COMPONENT" },
      },
    };
  }
  // OSS scanners have no server of record → record an intent in the local suppression ledger.
  return {
    findingId: sv.findingId, route: "close-at-source", source: "oss",
    action: `local suppression ledger (${prov.tool ?? "oss"}; no server of record)`,
    reason: `grounded refuted_fp (conf ${sv.confidence.toFixed(2)})`,
    request: { method: "LEDGER", url: "data/disposition/oss-suppressions.jsonl",
      body: { tool: prov.tool, file: prov.file, line: prov.line, title: prov.title, comment } },
  };
}

interface SscIssueLite { id: number; revision: number; issueInstanceId?: string; fullFileName?: string; lineNumber?: number }
const _pvCache = new Map<string, SscIssueLite[]>();

/** All issues in a project-version (paged, cached). Read-only. */
async function sscPvIssues(sscBase: string, token: string, pvid: number): Promise<SscIssueLite[]> {
  const ck = `${sscBase}#${pvid}`;
  if (_pvCache.has(ck)) return _pvCache.get(ck)!;
  const out: SscIssueLite[] = [];
  const page = 200;
  for (let start = 0; ; start += page) {
    const url = `${sscBase}/projectVersions/${pvid}/issues?start=${start}&limit=${page}&showsuppressed=true&showhidden=true&fields=id,revision,issueInstanceId,fullFileName,lineNumber`;
    const res = await fetch(url, { headers: { Authorization: `FortifyToken ${token}`, Accept: "application/json" } });
    if (!res.ok) break;
    const j = (await res.json()) as { data?: SscIssueLite[]; count?: number };
    const batch = j.data ?? [];
    out.push(...batch);
    if (batch.length < page) break;
    if (out.length > 20_000) break; // safety backstop
  }
  _pvCache.set(ck, out);
  return out;
}

/** Resolve a Fortify issue's {id, revision} within its pv — by issueInstanceId (exact; SSC has no
 *  instanceId search so we match the paged set in memory), falling back to (file,line). Read-only. */
async function resolveSscIssue(sscBase: string, token: string, r: { pvid: number; file?: string; line?: number; instanceId?: string }): Promise<{ id: number; revision: number; by: string } | null> {
  const issues = await sscPvIssues(sscBase, token, r.pvid);
  if (r.instanceId) { const hit = issues.find((i) => i.issueInstanceId === r.instanceId); if (hit) return { id: hit.id, revision: hit.revision ?? 0, by: "instanceId" }; }
  if (r.file) {
    const base = r.file.split("/").pop()!;
    const byLine = issues.filter((i) => (i.fullFileName ?? "").endsWith(r.file!) && i.lineNumber === r.line);
    const pick = byLine[0] ?? issues.filter((i) => (i.fullFileName ?? "").split("/").pop() === base && i.lineNumber === r.line)[0];
    if (pick) return { id: pick.id, revision: pick.revision ?? 0, by: byLine.length ? "file+line" : "basename+line" };
  }
  return null;
}

/** Why a live write must not be sent, or undefined when the request is fully resolved. */
export function liveWriteRefusal(source: Source, req: { url: string; body: unknown }, resolvedBy?: string): string | undefined {
  if (new URL(req.url).hostname.endsWith(".invalid")) return "live write requires a configured scanner endpoint";
  if (/<[^>]*>/.test(req.url) || /"<[^"]*>"/.test(JSON.stringify(req.body))) return "unresolved placeholder in request";
  if (source === "fortify-ssc" && resolvedBy !== "instanceId") return `SSC issue not resolved by instanceId (${resolvedBy ?? "unresolved"})`;
  return undefined;
}

export interface ExecuteOptions {
  dryRun?: boolean;             // default true
  ledgerPath?: string;          // disposition audit log (jsonl)
  sscToken?: string;
  iqAuth?: { username: string; password: string };
}

/** Carry out (or dry-run) a plan. Returns a record describing exactly what happened / would happen. */
export async function executeDisposition(plan: DispositionPlan, opts: ExecuteOptions = {}): Promise<Record<string, unknown>> {
  const dryRun = opts.dryRun !== false;
  const ledger = opts.ledgerPath ?? "data/disposition/disposition-log.jsonl";
  // The write this plan carries out: a close-at-source request (suppresses) OR a tag-only SSC annotation.
  // At most one is set (refuted_fp → request; valid/unclear SSC finding → tagWrite), so they never collide.
  let resolved = plan.request ?? plan.tagWrite;
  const writeKind = plan.request ? "close" : plan.tagWrite ? "tag" : "none";
  let status = "planned";
  let resolvedBy: string | undefined;

  // For Fortify, resolve the real id/revision (read-only, by file+line) so even the dry-run shows the exact body.
  if (plan.source === "fortify-ssc" && resolved && plan.resolve && opts.sscToken) {
    const base = resolved.url.split("/projectVersions")[0];
    if (base) {
      const hit = await resolveSscIssue(base, opts.sscToken, plan.resolve);
      if (hit) {
        resolved = structuredClone(resolved);
        (resolved.body as any).values.issues = [{ id: hit.id, revision: hit.revision }];
        status = `resolved(${hit.by})`;
        resolvedBy = hit.by;
      } else status = "unresolved(no file+line match)";
    }
  }

  // A live write — close OR tag — needs an exact target: SSC resolved by instanceId (file/basename+line can
  // hit a different issue), and no unresolved "<…>" placeholder anywhere in the request (IQ owner/violation
  // resolution is not implemented, so IQ writes are always refused here). Gated on "is a POST write", so a
  // tag-only write on a human-review/backlog plan is sent too — only its suppression was ever route-gated.
  const isPost = resolved?.method === "POST";
  const refusal = !dryRun && isPost ? liveWriteRefusal(plan.source, resolved!, resolvedBy) : undefined;
  if (refusal) {
    status = `refused(${refusal})`;
  } else if (!dryRun && isPost) {
    const headers: Record<string, string> = { "Content-Type": "application/json" };
    if (plan.source === "fortify-ssc" && opts.sscToken) headers.Authorization = `FortifyToken ${opts.sscToken}`;
    if (plan.source === "sonatype-iq" && opts.iqAuth) headers.Authorization = "Basic " + Buffer.from(`${opts.iqAuth.username}:${opts.iqAuth.password}`).toString("base64");
    const res = await fetch(resolved!.url, { method: "POST", headers, body: JSON.stringify(resolved!.body) });
    status = `LIVE ${res.status}${writeKind === "tag" ? " (tag-only)" : ""}`;
  } else if (!dryRun && resolved?.method === "LEDGER") {
    status = "ledgered";
  }

  const record = {
    ts: null as unknown, // stamped by caller (Date.now unavailable in some contexts)
    findingId: plan.findingId, route: plan.route, source: plan.source, writeKind,
    action: plan.action, reason: plan.reason, dryRun, status,
    request: dryRun ? resolved : undefined, queueItem: plan.queueItem,
  };
  await mkdir(dirname(ledger), { recursive: true });
  await appendFile(ledger, JSON.stringify(record) + "\n");
  return record;
}
