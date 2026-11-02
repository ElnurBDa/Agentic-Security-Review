/**
 * Fortify FPR adapter — parses a `.fpr` (zip) for the source→sink **dataflow traces** that the
 * SSC API does not expose. Output merges onto the SSC-API findings via the shared Fortify
 * InstanceID (fingerprint algo v2), enriching them with `code_flow`.
 *
 * FVDL structure (see docs/scanner-integration.md): Vulnerabilities/Vulnerability with
 * ClassInfo + InstanceInfo + AnalysisInfo/Unified/Trace, where trace entries are NodeRefs into
 * a shared UnifiedNodePool (+ inline Nodes). Snippets and Descriptions are separate sections.
 * audit.xml carries suppression + the "Analysis" tag per instanceId → human verdicts.
 */
import { unzipSync } from "fflate";
import { XMLParser } from "fast-xml-parser";
import { fromFortifySeverityNumber } from "../core/severity.ts";
import type { ObservationSourceState, TraceNode, TraceRole } from "../db/schema.ts";
import type {
  CanonicalObservation, HumanVerdict, ParsedScan, ScannerAdapter,
} from "./types.ts";

const ANALYSIS_TAG_GUID = process.env.SSC_ANALYSIS_TAG_GUID ?? "00000000-0000-4000-8000-000000000001";

const parser = new XMLParser({
  ignoreAttributes: false,
  attributeNamePrefix: "@_",
  removeNSPrefix: true,
  textNodeName: "#text",
  // Disable entity expansion: large FVDLs (e.g. 51MB) trip fast-xml-parser's expansion guard on
  // the many &lt;/&gt; in snippets. We unescape the 5 predefined entities ourselves (unescapeXml).
  processEntities: false,
  isArray: (name) =>
    ["Vulnerability", "Node", "Entry", "Snippet", "Description", "Issue", "Tag"].includes(name),
});

const unescapeXml = (s: string) => s
  .replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"')
  .replace(/&apos;/g, "'").replace(/&amp;/g, "&");

type Any = Record<string, any>;
const asArray = <T>(v: T | T[] | undefined): T[] => (v == null ? [] : Array.isArray(v) ? v : [v]);
const textOf = (v: any): string | undefined =>
  v == null ? undefined : typeof v === "string" ? v : (v["#text"] as string | undefined);
const clean = (s?: string) => s == null ? undefined : unescapeXml(s.replace(/\s+/g, " ").trim());

interface PoolNode { path?: string; line?: number; action?: string; snippetId?: string }

function resolveNode(n: Any | undefined): PoolNode | undefined {
  if (!n) return undefined;
  const loc = n.SourceLocation;
  return {
    path: loc?.["@_path"],
    line: loc?.["@_line"] != null ? Number(loc["@_line"]) : undefined,
    action: clean(textOf(n.Action)),
    snippetId: loc?.["@_snippet"],
  };
}

export class FortifyFprAdapter implements ScannerAdapter {
  readonly key = "fortify-fpr";

  async parseFile(bytes: Uint8Array, meta: Record<string, unknown>): Promise<ParsedScan> {
    const repoName = String(meta.repoName ?? "unknown");
    const filename = String(meta.filename ?? "scan.fpr");

    const files = unzipSync(bytes);
    const fvdlBytes = files["audit.fvdl"];
    if (!fvdlBytes) throw new Error("audit.fvdl not found in FPR");
    const fvdl = parser.parse(new TextDecoder().decode(fvdlBytes)).FVDL as Any;

    // shared pools
    const pool = new Map<string, Any>();
    for (const n of asArray<Any>(fvdl.UnifiedNodePool?.Node)) pool.set(String(n["@_id"]), n);
    const snippets = new Map<string, string>();
    for (const s of asArray<Any>(fvdl.Snippets?.Snippet)) {
      const txt = clean(textOf(s.Text));
      if (txt) snippets.set(String(s["@_id"]), txt.slice(0, 300));
    }

    // audit.xml → suppression / Analysis tag per instanceId
    const audit = this.parseAudit(files["audit.xml"]);

    const observations: CanonicalObservation[] = [];
    for (const v of asArray<Any>(fvdl.Vulnerabilities?.Vulnerability)) {
      const ci = v.ClassInfo ?? {};
      const ii = v.InstanceInfo ?? {};
      const instanceId = textOf(ii.InstanceID);
      const type = textOf(ci.Type);
      const subtype = textOf(ci.Subtype);
      const category = subtype ? `${type}: ${subtype}` : type;
      const sev = Number(textOf(ii.InstanceSeverity) ?? textOf(ci.DefaultSeverity));
      const unified = v.AnalysisInfo?.Unified;
      const fnName = unified?.Context?.Function?.["@_name"];

      // A vulnerability may carry several <Trace> elements (so Trace is an array); each is a
      // separate source→sink path. Resolve every one into an ordered node list.
      const flows: TraceNode[][] = [];
      for (const tr of asArray<Any>(unified?.Trace)) {
        const resolved: PoolNode[] = [];
        for (const e of asArray<Any>(tr?.Primary?.Entry)) {
          if (e.NodeRef) { const n = pool.get(String(e.NodeRef["@_id"])); if (n) resolved.push(resolveNode(n)!); }
          else if (e.Node) { const r = resolveNode(asArray<Any>(e.Node)[0]); if (r) resolved.push(r); }
        }
        if (resolved.length) {
          flows.push(resolved.map((n, i) => ({
            role: (i === 0 ? "source" : i === resolved.length - 1 ? "sink" : "passthrough") as TraceRole,
            file: n.path, line: n.line, note: n.action,
            snippet: n.snippetId ? snippets.get(n.snippetId) : undefined,
          })));
        }
      }
      const primaryFlow = flows[0] ?? [];
      const sink = primaryFlow[primaryFlow.length - 1];

      const triage = instanceId ? audit.get(instanceId) : undefined;

      observations.push({
        findingClass: "sast",
        title: type ?? category ?? "Fortify finding",
        category,
        normalizedSeverity: fromFortifySeverityNumber(Number.isFinite(sev) ? sev : null),
        severityRaw: Number.isFinite(sev) ? String(sev) : undefined,
        confidenceRaw: Number(textOf(ii.Confidence)) || undefined,
        toolRuleId: textOf(ci.ClassID),
        toolFindingId: instanceId,
        findingLocation: { file: sink?.file, line: sink?.line, sink: fnName ?? sink?.note },
        location: { file: sink?.file, line: sink?.line, sink: fnName ?? sink?.note },
        message: clean(textOf(ci.AnalyzerName)),
        codeFlows: flows.length ? flows : undefined,
        humanVerdict: triage?.verdict,
        sourceState: triage?.state,
        fingerprintHints: { toolInstanceId: instanceId, sink: fnName },
        raw: {
          classId: textOf(ci.ClassID), analyzer: textOf(ci.AnalyzerName),
          kingdom: textOf(ci.Kingdom), instanceSeverity: sev, type, subtype,
        },
      });
    }

    return {
      repository: { source: "gitlab", pathWithNamespace: repoName },
      scan: {
        toolKey: this.key, scanType: "sast", ingestionSource: "file",
        sourceRef: filename, stats: { vulnerabilities: observations.length },
      },
      observations,
      rawArtifact: { filename, bytes },
    };
  }

  private parseAudit(auditBytes?: Uint8Array) {
    return auditBytes ? parseAuditXml(new TextDecoder().decode(auditBytes)) : new Map<string, AuditTriage>();
  }
}

export interface AuditTriage { verdict?: HumanVerdict; state?: ObservationSourceState }

/** audit.xml → per-instanceId triage. Only the "Analysis" tag is a human verdict (design rule); suppression
 *  is kept as source state (design rule) — audit.xml carries no suppression reason, so none is recorded. */
export function parseAuditXml(xml: string): Map<string, AuditTriage> {
  const map = new Map<string, AuditTriage>();
  const audit = parser.parse(xml).Audit as Any;
  for (const iss of asArray<Any>(audit?.IssueList?.Issue)) {
    const instanceId = iss["@_instanceId"];
    if (!instanceId) continue;
    const suppressed = String(iss["@_suppressed"]) === "true";
    let analysis: string | undefined;
    for (const tag of asArray<Any>(iss.Tag)) {
      if (tag["@_id"] === ANALYSIS_TAG_GUID) analysis = textOf(tag.Value);
    }
    const verdict: HumanVerdict | undefined =
      analysis === "Exploitable" ? { outcome: "supported_tp", reasoning: "FPR Analysis = Exploitable" }
      : analysis === "Not an Issue" ? { outcome: "refuted_fp", reasoning: "FPR Analysis = Not an Issue" }
      : undefined;
    const state = suppressed || analysis ? { ...(suppressed ? { suppressed: true } : {}), ...(analysis ? { analysis } : {}) } : undefined;
    if (verdict || state) map.set(instanceId, { verdict, state });
  }
  return map;
}
