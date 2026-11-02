/**
 * Fortify SSC adapter — https://ssc.example.invalid/api/v1
 *
 * SSC holds BOTH finding classes (see docs/scanner-integration.md):
 *   engineType "SCA"      → Fortify SAST  → finding_class "sast"
 *   engineType "SONATYPE" → Sonatype SCA  → finding_class "sca"
 *
 * The API exposes issue metadata, `sink`, and human audit state, but NOT full dataflow
 * traces ("Trace is not available"); those come from the FPR adapter (Phase 0.2).
 *
 * Status: client + mapping are real; it emits one ParsedScan per (projectVersion, engineType).
 */
import { fromCvssScore, fromFortifyFriority, type NormalizedSeverity } from "../core/severity.ts";
import type {
  CanonicalObservation, CanonicalRepository, HumanVerdict, ParsedScan, ScannerAdapter,
} from "./types.ts";
import type { ObservationSourceState } from "../db/schema.ts";

const ANALYSIS_TAG_GUID = process.env.SSC_ANALYSIS_TAG_GUID ?? "00000000-0000-4000-8000-000000000001";

export interface SscConfig {
  baseUrl: string;      // e.g. https://ssc.example.invalid/api/v1
  token: string;        // base64 FortifyToken
  rejectUnauthorized?: boolean;
}

export interface SscIssue {
  id: number;
  issueInstanceId?: string;
  engineType?: string;          // "SCA" | "SONATYPE" | …
  analyzer?: string;            // "Structural" | "Data Flow" | "Configuration"
  issueName?: string;
  friority?: string;            // Critical | High | Medium | Low
  severity?: number;
  confidence?: number;
  kingdom?: string;
  primaryLocation?: string;
  fullFileName?: string;
  lineNumber?: number;
  primaryRuleGuid?: string;
  mappedCategory?: string;
  reviewed?: boolean | null;
  suppressed?: boolean;
  removed?: boolean;
  hidden?: boolean;
  foundDate?: string;
  [k: string]: unknown;
}

export class SscClient {
  constructor(private cfg: SscConfig) {
    // TLS verification remains enabled by default; custom CA material is supplied by the runtime.
    if (cfg.rejectUnauthorized === false) {
      process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";
      console.warn("[ssc] TLS verification disabled (SSC_TLS_REJECT_UNAUTHORIZED=false)");
    }
  }

  private async get<T>(path: string): Promise<T> {
    const res = await fetch(this.cfg.baseUrl + path, {
      headers: { Authorization: `FortifyToken ${this.cfg.token}`, Accept: "application/json" },
    });
    if (!res.ok) throw new Error(`SSC ${path} → HTTP ${res.status}`);
    return (await res.json()) as T;
  }

  listProjectVersions() {
    return this.get<{ data: Array<{ id: number; name: string; project: { id: number; name: string } }> }>(
      "/projectVersions?limit=200&fields=id,name,project",
    );
  }

  async listIssues(pvid: number): Promise<SscIssue[]> {
    const out: SscIssue[] = [];
    const page = 200;
    for (let start = 0; ; start += page) {
      // Default to what analysts see: skip template-hidden noise, keep suppressed items so
      // their human verdicts import (design rule). `showhidden=true` would pull thousands of hidden rows.
      const q = `/projectVersions/${pvid}/issues?start=${start}&limit=${page}` +
        `&showhidden=false&showremoved=false&showsuppressed=true`;
      const r = await this.get<{ data: SscIssue[]; count: number }>(q);
      out.push(...r.data);
      if (out.length >= r.count || r.data.length === 0) break;
    }
    return out;
  }

  getIssueDetails(id: number) {
    return this.get<{ data: Record<string, unknown> }>(`/issueDetails/${id}`);
  }

  getProjectVersion(pvid: number) {
    return this.get<{ data: { id: number; name: string; project: { id: number; name: string } } }>(
      `/projectVersions/${pvid}`,
    );
  }

  // ── FPR download (for dataflow traces; see docs/scanner-integration.md) ──
  private hostUrl() {
    return this.cfg.baseUrl.replace(/\/api\/v1\/?$/, "");
  }

  async mintDownloadToken(): Promise<string> {
    const res = await fetch(this.cfg.baseUrl + "/fileTokens", {
      method: "POST",
      headers: {
        Authorization: `FortifyToken ${this.cfg.token}`,
        "Content-Type": "application/json", Accept: "application/json",
      },
      body: JSON.stringify({ fileTokenType: "DOWNLOAD" }),
    });
    if (!res.ok) throw new Error(`SSC fileTokens → HTTP ${res.status}`);
    const j = (await res.json()) as { data: { token: string } };
    return j.data.token;
  }

  /** Download the current merged application-state FPR for a project version. */
  async downloadCurrentFpr(pvid: number): Promise<Uint8Array> {
    const mat = await this.mintDownloadToken();
    const url = `${this.hostUrl()}/download/currentStateFprDownload.html` +
      `?id=${pvid}&mat=${encodeURIComponent(mat)}&clientVersion=22.2.0.0`;
    const res = await fetch(url, { headers: { Authorization: `FortifyToken ${this.cfg.token}` } });
    if (!res.ok) throw new Error(`SSC FPR download → HTTP ${res.status}`);
    return new Uint8Array(await res.arrayBuffer());
  }
}

// ─── mapping ───────────────────────────────────────────────────────────────────

function classFor(engineType?: string): "sast" | "sca" {
  return (engineType ?? "").toUpperCase() === "SONATYPE" ? "sca" : "sast";
}

function severityFor(issue: SscIssue, klass: "sast" | "sca"): NormalizedSeverity {
  if (klass === "sca" && typeof issue.severity === "number") {
    // SONATYPE severity is a CVSS-like 0–10 value.
    return fromCvssScore(issue.severity);
  }
  return fromFortifyFriority(issue.friority);
}

/** Analysis tag → a pre-set human verdict (design rule). Suppression alone is NOT a verdict (design rule): it is
 *  kept as source state — SSC's issue list gives no reason, so none is recorded. */
export function humanVerdictFor(_issue: SscIssue, details?: Record<string, unknown>): HumanVerdict | undefined {
  const analysis = readAnalysisTag(details);
  if (analysis === "Exploitable") return { outcome: "supported_tp", reasoning: "SSC Analysis = Exploitable" };
  if (analysis === "Not an Issue") return { outcome: "refuted_fp", reasoning: "SSC Analysis = Not an Issue" };
  return undefined;
}

export function sscSourceState(issue: SscIssue, details?: Record<string, unknown>): ObservationSourceState | undefined {
  const analysis = readAnalysisTag(details);
  if (!issue.suppressed && !analysis) return undefined;
  return { ...(issue.suppressed ? { suppressed: true } : {}), ...(analysis ? { analysis } : {}) };
}

function readAnalysisTag(details?: Record<string, unknown>): string | undefined {
  const tags = details?.["customTagValues"];
  if (!Array.isArray(tags)) return undefined;
  for (const t of tags as Array<Record<string, unknown>>) {
    if (t["customTagGuid"] === ANALYSIS_TAG_GUID) {
      return (t["tagValue"] ?? t["value"]) as string | undefined;
    }
  }
  return undefined;
}

export interface FortifySscAdapterOpts {
  config: SscConfig;
  /** Restrict to specific project-version ids; omit for all. */
  projectVersionIds?: number[];
  /** Fetch issueDetails per issue to resolve sink + audit tag (slower, richer). Default true. */
  enrichDetails?: boolean;
  /** Ingest SONATYPE (SCA) issues too. Default false — Sonatype IQ is the authoritative SCA
   *  source (richer: CVE/CVSS/CWE), so SSC's SONATYPE mirror is skipped to avoid duplicates. */
  includeSonatype?: boolean;
}

export class FortifySscAdapter implements ScannerAdapter {
  readonly key = "fortify-ssc";
  private client: SscClient;

  constructor(private opts: FortifySscAdapterOpts) {
    this.client = new SscClient(opts.config);
  }

  async parseApi(): Promise<ParsedScan[]> {
    const pvs = (await this.client.listProjectVersions()).data;
    const selected = this.opts.projectVersionIds
      ? pvs.filter((v) => this.opts.projectVersionIds!.includes(v.id))
      : pvs;

    const parsed: ParsedScan[] = [];
    for (const pv of selected) {
      const repository: CanonicalRepository = {
        source: "gitlab",
        pathWithNamespace: pv.project.name, // TODO: resolve true GitLab path via discovery (design rule)
      };
      const issues = await this.client.listIssues(pv.id);

      // one ParsedScan per engineType so scan.scan_type is coherent
      const byEngine = new Map<string, SscIssue[]>();
      for (const it of issues) {
        const e = (it.engineType ?? "SCA").toUpperCase();
        (byEngine.get(e) ?? byEngine.set(e, []).get(e)!).push(it);
      }

      for (const [engine, group] of byEngine) {
        if (engine === "SONATYPE" && !this.opts.includeSonatype) continue; // IQ owns SCA
        const klass = classFor(engine);
        const observations: CanonicalObservation[] = [];
        for (const issue of group) {
          const details = this.opts.enrichDetails !== false
            ? (await this.client.getIssueDetails(issue.id)).data
            : undefined;
          observations.push(this.mapIssue(issue, klass, details));
        }
        parsed.push({
          repository,
          scan: {
            toolKey: this.key,
            scanType: klass,
            ingestionSource: "api",
            sourceRef: `ssc:pv/${pv.id}:${engine}`,
            stats: { issueCount: group.length, projectVersionId: pv.id, app: pv.project.name },
          },
          observations,
        });
      }
    }
    return parsed;
  }

  private mapIssue(
    issue: SscIssue, klass: "sast" | "sca", details?: Record<string, unknown>,
  ): CanonicalObservation {
    const sink = (details?.["sink"] as string | undefined) ?? undefined;
    const category = issue.mappedCategory ?? issue.issueName ?? issue.kingdom;
    return {
      findingClass: klass,
      title: issue.issueName ?? category ?? "Unnamed finding",
      category,
      normalizedSeverity: severityFor(issue, klass),
      severityRaw: issue.friority ?? (issue.severity != null ? String(issue.severity) : undefined),
      confidenceRaw: issue.confidence,
      toolRuleId: issue.primaryRuleGuid ?? issue.issueName,
      toolFindingId: issue.issueInstanceId ?? String(issue.id),
      findingLocation: { file: issue.fullFileName, line: issue.lineNumber, sink },
      location: { file: issue.fullFileName, line: issue.lineNumber, sink },
      message: (details?.["brief"] as string | undefined) ?? undefined,
      humanVerdict: humanVerdictFor(issue, details),
      sourceState: sscSourceState(issue, details),
      fingerprintHints: {
        // Fortify InstanceID == FVDL InstanceID, so SSC-API and FPR ingests merge (SAST).
        toolInstanceId: klass === "sast" ? issue.issueInstanceId : undefined,
        sink: sink ?? issue.fullFileName,
        packageName: klass === "sca" ? issue.primaryLocation : undefined,
      },
      raw: { ...issue, _details: details },
    };
  }
}
