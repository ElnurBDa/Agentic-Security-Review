/**
 * SARIF adapter — the OSS/CE lingua franca (Semgrep, CodeQL, gosec, Trivy, Bandit, …).
 *
 * One adapter, many tools: `scan.toolKey` is the real driver name (e.g. "semgrep") while
 * `scan.adapterKey` stays "sarif". Maps results → findings, rule CWE/security-severity →
 * severity, and SARIF codeFlows/threadFlows → `code_flow` source→sink traces.
 *
 * parseFile(bytes, { repoName, findingClass? }) — SARIF carries no repo identity, so the
 * caller supplies it.
 */
import { fromCvssScore, fromGenericSeverity, type NormalizedSeverity } from "../core/severity.ts";
import type { TraceNode, TraceRole } from "../db/schema.ts";
import type {
  CanonicalObservation, FindingClass, ParsedScan, ScannerAdapter,
} from "./types.ts";

type Any = Record<string, any>;

function levelToSeverity(level?: string): NormalizedSeverity {
  switch ((level ?? "warning").toLowerCase()) {
    case "error": return "high";
    case "warning": return "medium";
    case "note": return "low";
    case "none": return "info";
    default: return "medium";
  }
}

/** SARIF `security-severity` is a CVSS-like number in a string. */
function severityOf(rule: Any | undefined, result: Any): NormalizedSeverity {
  const ss = rule?.properties?.["security-severity"] ?? result.properties?.["security-severity"];
  if (ss != null && !Number.isNaN(Number(ss))) return fromCvssScore(Number(ss));
  const sev = result.properties?.severity;
  if (sev) return fromGenericSeverity(sev);
  return levelToSeverity(result.level ?? rule?.defaultConfiguration?.level);
}

function cweOf(rule: Any | undefined, result: Any): string | undefined {
  const raw = rule?.properties?.cwe ?? result.properties?.cwe ?? rule?.properties?.tags;
  const arr = Array.isArray(raw) ? raw : raw != null ? [raw] : [];
  for (const t of arr) {
    const m = String(t).match(/CWE[-:]?\s*(\d+)/i);
    if (m) return `CWE-${m[1]}`;
  }
  return undefined;
}

function physical(loc: Any | undefined): { file?: string; line?: number; snippet?: string } {
  const p = loc?.physicalLocation;
  return {
    file: p?.artifactLocation?.uri,
    line: p?.region?.startLine,
    snippet: p?.region?.snippet?.text,
  };
}

/** SARIF codeFlows → ordered trace node lists. */
function codeFlowsOf(result: Any): TraceNode[][] {
  const flows: TraceNode[][] = [];
  for (const cf of (result.codeFlows ?? []) as Any[]) {
    for (const tf of (cf.threadFlows ?? []) as Any[]) {
      const locs = (tf.locations ?? []) as Any[];
      const nodes: TraceNode[] = locs.map((l, i) => {
        const ph = physical(l.location);
        return {
          role: (i === 0 ? "source" : i === locs.length - 1 ? "sink" : "passthrough") as TraceRole,
          file: ph.file, line: ph.line, snippet: ph.snippet?.slice(0, 300),
          note: l.location?.message?.text,
        };
      });
      if (nodes.length) flows.push(nodes);
    }
  }
  return flows;
}

export class SarifAdapter implements ScannerAdapter {
  readonly key = "sarif";

  async parseFile(bytes: Uint8Array, meta: Record<string, unknown>): Promise<ParsedScan> {
    const repoName = String(meta.repoName ?? "unknown");
    const findingClass = (meta.findingClass as FindingClass) ?? "sast";
    const sarif = JSON.parse(new TextDecoder().decode(bytes)) as Any;
    const run = (sarif.runs ?? [])[0];
    if (!run) throw new Error("SARIF has no runs");

    const driver = run.tool?.driver ?? {};
    const toolKey = String(driver.name ?? "sarif").toLowerCase();
    const rules = new Map<string, Any>();
    for (const r of (driver.rules ?? []) as Any[]) rules.set(String(r.id), r);

    const observations: CanonicalObservation[] = [];
    for (const res of (run.results ?? []) as Any[]) {
      const rule = res.ruleId ? rules.get(String(res.ruleId)) : undefined;
      const loc = physical((res.locations ?? [])[0]);
      const flows = codeFlowsOf(res);
      const sink = flows[0]?.[flows[0].length - 1];
      const title = rule?.name ?? res.message?.text?.split("\n")[0]?.slice(0, 120) ?? res.ruleId ?? "SARIF finding";
      // stable per-finding id if the tool provides partial fingerprints
      const fp = res.partialFingerprints
        ? Object.values(res.partialFingerprints as Record<string, string>)[0]
        : undefined;

      // Trivy/Grype SARIF: the ruleId is a CVE/GHSA → treat as SCA + catalog the vuln.
      const cve = /\b(CVE-\d{4}-\d+|GHSA-[0-9a-z-]+)\b/i.exec(res.ruleId ?? "")?.[1];
      const klass = cve ? "sca" : findingClass;
      const pkg = /Package:\s*([^\s\n]+)/i.exec(res.message?.text ?? "")?.[1]
        ?? (res.properties?.["package"] as string | undefined);
      const secSev = rule?.properties?.["security-severity"] ?? res.properties?.["security-severity"];

      observations.push({
        findingClass: klass,
        title,
        category: cve ? "Vulnerable Dependency" : (rule?.name ?? res.ruleId),
        cwe: cweOf(rule, res),
        normalizedSeverity: severityOf(rule, res),
        severityRaw: res.level,
        toolRuleId: res.ruleId,
        toolFindingId: fp ?? (cve ? `${pkg ?? loc.file}|${cve}` : `${res.ruleId}:${loc.file}:${loc.line}`),
        findingLocation: cve ? { packageName: pkg, file: loc.file } : { file: loc.file, line: loc.line, sink: sink?.note },
        location: { file: loc.file, line: loc.line, snippet: loc.snippet?.slice(0, 300), packageName: pkg },
        message: res.message?.text,
        codeFlows: flows.length ? flows : undefined,
        vulnerability: cve
          ? { externalId: cve, cvssScore: secSev != null ? Number(secSev) : undefined, cwe: cweOf(rule, res) ? [cweOf(rule, res)!] : undefined }
          : undefined,
        fingerprintHints: cve
          ? { vulnerabilityId: cve, packageName: pkg }
          : { toolInstanceId: fp, sink: res.ruleId },
        raw: res,
      });
    }

    return {
      repository: { source: "gitlab", pathWithNamespace: repoName },
      scan: {
        toolKey, adapterKey: this.key, toolVersion: driver.version,
        scanType: findingClass, ingestionSource: "file",
        sourceRef: String(meta.filename ?? `${toolKey}.sarif`),
        stats: { results: observations.length },
      },
      observations,
      rawArtifact: { filename: String(meta.filename ?? `${toolKey}.sarif`), bytes },
    };
  }
}
