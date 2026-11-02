/**
 * Adapter contract — the ONLY tool-specific surface in Phase 0.
 *
 * An adapter turns a scanner's output (API responses or an artifact file) into a tool-agnostic
 * `ParsedScan`. Everything downstream (fingerprint → upsert finding → insert observation →
 * store raw → seed human verdicts) is shared and lives outside the adapter.
 *
 * See adapters/README.md for how to add one.
 */
import type {
  FindingLocation, ObservationLocation, ObservationSourceState, TraceNode,
} from "../db/schema.ts";
import type { NormalizedSeverity } from "../core/severity.ts";

export type FindingClass = "sast" | "sca" | "secret" | "iac" | "dast" | "container";

/** A human decision already recorded in the scanner (imported as a `human` verdict — design rule). */
export interface HumanVerdict {
  outcome: "supported_tp" | "refuted_fp" | "inconclusive";
  reasoning?: string;
}

/** Enrichment for an SCA observation → upserted into the shared `vulnerability` catalog. */
export interface CanonicalVulnerability {
  externalId: string;            // CVE-…, GHSA-…, sonatype-…
  cvssVector?: string;
  cvssScore?: number;
  summary?: string;
  cwe?: string[];
  references?: unknown[];
}

export interface CanonicalObservation {
  findingClass: FindingClass;
  title: string;
  category?: string;
  cwe?: string;

  normalizedSeverity: NormalizedSeverity;
  severityRaw?: string;
  confidenceRaw?: number;

  toolRuleId?: string;           // Fortify category/subtype, Semgrep rule id, CVE id
  toolFindingId?: string;        // issueInstanceId, SARIF guid, IQ hash (stable per tool)

  findingLocation?: FindingLocation;    // for the finding's primary_location
  location?: ObservationLocation;       // this observation's precise location
  message?: string;

  /** Zero or more source→sink traces (SAST). */
  codeFlows?: TraceNode[][];
  /** SCA enrichment. */
  vulnerability?: CanonicalVulnerability;
  /** Pre-existing human decision in the scanner — an explicit analysis label only (e.g. Fortify
   *  "Analysis", IQ status). Suppression / waivers go to `sourceState`, never here. */
  humanVerdict?: HumanVerdict;
  /** Source-tool triage state of this sighting (suppressed, waived, tags) as reported. */
  sourceState?: ObservationSourceState;

  /** Fields the fingerprint strategy needs (adapter supplies; core computes the hash). */
  fingerprintHints: {
    sink?: string;               // SAST: enclosing symbol / dataflow sink
    toolInstanceId?: string;     // SAST: tool-native stable id (Fortify InstanceID) — preferred
    purl?: string;               // SCA: package URL (version stripped by core)
    packageName?: string;
    vulnerabilityId?: string;
    rule?: string;               // secret
    valueFingerprint?: string;   // secret
  };

  /** Full tool-native record — nothing is lost. */
  raw: Record<string, unknown>;
}

export interface CanonicalScan {
  toolKey: string;               // matches tool.key in the registry (e.g. "semgrep")
  adapterKey?: string;           // the adapter that parsed it (e.g. "sarif"); defaults to toolKey
  toolVersion?: string;
  scanType: FindingClass;
  commitSha?: string;
  branch?: string;
  ingestionSource: "file" | "api";
  sourceRef?: string;            // filename / SSC appVersionId / pipeline id
  scannedAt?: Date;
  stats?: Record<string, unknown>;
}

/** Repo the scan belongs to (adapter resolves this from the source). */
export interface CanonicalRepository {
  source: "gitlab" | "github";
  externalId?: string;
  pathWithNamespace: string;
  url?: string;
  defaultBranch?: string;
}

export interface ParsedScan {
  repository: CanonicalRepository;
  scan: CanonicalScan;
  observations: CanonicalObservation[];
  /** The original artifact bytes to stash in MinIO, if any (file ingestion). */
  rawArtifact?: { filename: string; bytes: Uint8Array };
}

export interface ScannerAdapter {
  /** Must match a `tool.key` / `tool.adapter_key`. */
  readonly key: string;
  /** Pull from the tool's API. */
  parseApi?(opts: Record<string, unknown>): Promise<ParsedScan[]>;
  /** Parse an uploaded artifact file. */
  parseFile?(bytes: Uint8Array, meta: Record<string, unknown>): Promise<ParsedScan>;
}
