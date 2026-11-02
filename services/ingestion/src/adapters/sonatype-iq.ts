/**
 * Sonatype IQ adapter — http://iq.example.invalid:8070  (NexusIQ)
 *
 * The authoritative SCA source (richer than SSC's SONATYPE mirror): per-component CVEs with
 * CVSS score/vector/CWE, and a policy report with waivers. One SCA finding per
 * (component, CVE); CVEs populate the shared `vulnerability` catalog.
 *
 * Flow: GET /api/v2/reports/applications/{internalId} → each report's `reportDataUrl`
 *   (= …/reports/{id}/raw) → components[].securityData.securityIssues[]. Human triage comes
 *   from the security issue `status` and policy `waived` flags.
 */
import { fromCvssScore } from "../core/severity.ts";
import type {
  CanonicalObservation, HumanVerdict, ParsedScan, ScannerAdapter,
} from "./types.ts";
import type { ObservationSourceState } from "../db/schema.ts";

export interface IqConfig { baseUrl: string; username: string; password: string }

interface IqApp { id: string; publicId: string; name: string }
interface IqSecurityIssue {
  source?: string; reference?: string; severity?: number; status?: string;
  url?: string; threatCategory?: string; cwe?: string; cvssVector?: string;
}
interface IqComponent {
  packageUrl?: string;
  componentIdentifier?: { format?: string; coordinates?: Record<string, string> };
  securityData?: { securityIssues?: IqSecurityIssue[] };
  /** Present in newer IQ report formats; optional — read defensively. */
  dependencyData?: { directDependency?: boolean; innerSource?: boolean };
  /** Where IQ found the component in the scanned artifact (e.g. lib/x.jar, node_modules/x/package.json). */
  pathnames?: string[];
}

export class IqClient {
  private authHeader: string;
  constructor(private cfg: IqConfig) {
    this.authHeader = "Basic " + Buffer.from(`${cfg.username}:${cfg.password}`).toString("base64");
  }
  private async get<T>(path: string): Promise<T> {
    const url = this.cfg.baseUrl + (path.startsWith("/") ? path : "/" + path);
    const res = await fetch(url, { headers: { Authorization: this.authHeader, Accept: "application/json" } });
    if (!res.ok) throw new Error(`IQ ${path} → HTTP ${res.status}`);
    return (await res.json()) as T;
  }
  listApplications() { return this.get<{ applications: IqApp[] }>("/api/v2/applications"); }
  getReports(internalId: string) {
    return this.get<Array<{ stage: string; reportDataUrl: string; evaluationDate?: string }>>(
      `/api/v2/reports/applications/${internalId}`);
  }
  getRawReport(reportDataUrl: string) { return this.get<{ components: IqComponent[] }>(reportDataUrl); }
  getPolicyReport(reportDataUrl: string) {
    return this.get<{ components: Array<{ packageUrl?: string; violations?: Array<{ waived?: boolean; policyThreatCategory?: string }> }> }>(
      reportDataUrl.replace(/\/raw$/, "/policy"));
  }
}

function ecosystemOf(purl?: string): string | undefined {
  const m = purl?.match(/^pkg:([^/]+)\//);
  return m?.[1];
}

/** IQ security-issue status → a human verdict where it reflects analyst triage. */
function statusToVerdict(status?: string): HumanVerdict | undefined {
  switch ((status ?? "").toLowerCase()) {
    case "not applicable": return { outcome: "refuted_fp", reasoning: "IQ status = Not Applicable" };
    case "confirmed": return { outcome: "supported_tp", reasoning: "IQ status = Confirmed" };
    default: return undefined;
  }
}

/** A policy waiver is an exception recorded in IQ, but the policy report gives neither its reason
 *  nor who approved it — so it is kept as source state, not as accepted risk or a false positive (design rule). */
export function iqSourceState(status: string | undefined, waived: boolean): ObservationSourceState | undefined {
  if (!status && !waived) return undefined;
  return { ...(status ? { status } : {}), ...(waived ? { waived: true } : {}) };
}

export interface IqAdapterOpts {
  config: IqConfig;
  /** Restrict to specific application publicIds; omit for all. */
  publicIds?: string[];
}

export class SonatypeIqAdapter implements ScannerAdapter {
  readonly key = "sonatype-iq";
  private client: IqClient;
  constructor(private opts: IqAdapterOpts) { this.client = new IqClient(opts.config); }

  async parseApi(): Promise<ParsedScan[]> {
    const apps = (await this.client.listApplications()).applications;
    const selected = this.opts.publicIds
      ? apps.filter((a) => this.opts.publicIds!.includes(a.publicId))
      : apps;

    const out: ParsedScan[] = [];
    for (const app of selected) {
      const reports = await this.client.getReports(app.id);
      if (!reports.length) continue;
      const report = reports[0]!; // latest/primary stage
      const raw = await this.client.getRawReport(report.reportDataUrl);
      // components whose SECURITY violation is waived → source state (design rule), never a verdict.
      const waived = new Set<string>();
      try {
        for (const c of (await this.client.getPolicyReport(report.reportDataUrl)).components ?? []) {
          if ((c.violations ?? []).some((v) => v.waived && v.policyThreatCategory === "SECURITY") && c.packageUrl) {
            waived.add(c.packageUrl);
          }
        }
      } catch { /* policy report optional */ }
      const observations: CanonicalObservation[] = [];
      for (const comp of raw.components ?? []) {
        const issues = comp.securityData?.securityIssues ?? [];
        if (!issues.length) continue;
        const coords = comp.componentIdentifier?.coordinates ?? {};
        const pkg = coords.packageId ?? coords.artifactId ?? comp.packageUrl;
        const version = coords.version;
        for (const issue of issues) {
          const cve = issue.reference;
          if (!cve) continue;
          observations.push({
            findingClass: "sca",
            title: `${cve} in ${pkg}${version ? "@" + version : ""}`,
            category: issue.threatCategory ?? "Vulnerable Dependency",
            cwe: issue.cwe,
            normalizedSeverity: fromCvssScore(issue.severity),
            severityRaw: issue.severity != null ? String(issue.severity) : undefined,
            toolRuleId: cve,
            toolFindingId: `${comp.packageUrl}|${cve}`,
            findingLocation: {
              purl: comp.packageUrl, packageName: pkg, version, ecosystem: ecosystemOf(comp.packageUrl),
            },
            location: { purl: comp.packageUrl, packageName: pkg, version },
            message: issue.threatCategory,
            vulnerability: {
              externalId: cve, cvssScore: issue.severity, cvssVector: issue.cvssVector,
              cwe: issue.cwe ? [issue.cwe] : undefined, references: issue.url ? [issue.url] : [],
            },
            humanVerdict: statusToVerdict(issue.status),
            sourceState: iqSourceState(issue.status, !!comp.packageUrl && waived.has(comp.packageUrl)),
            fingerprintHints: { purl: comp.packageUrl, vulnerabilityId: cve, packageName: pkg },
            raw: {
              ...issue, purl: comp.packageUrl, coordinates: coords,
              // SCA adjudication evidence (direct vs transitive, where it was found)
              dependency: comp.dependencyData ?? undefined,
              pathnames: Array.isArray(comp.pathnames) ? comp.pathnames.slice(0, 20) : undefined,
            },
          });
        }
      }
      out.push({
        repository: { source: "gitlab", pathWithNamespace: app.publicId },
        scan: {
          toolKey: this.key, scanType: "sca", ingestionSource: "api",
          sourceRef: `iq:${app.publicId}:${report.stage}`,
          scannedAt: report.evaluationDate ? new Date(report.evaluationDate) : undefined,
          stats: { components: raw.components?.length ?? 0, findings: observations.length },
        },
        observations,
      });
    }
    return out;
  }
}
