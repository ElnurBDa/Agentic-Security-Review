/**
 * A connector DEFINITION is the code for one kind of source (a scanner API, a CI artifact format, a
 * Phase-2 agent). A connector INSTANCE (table `connector`) is its configuration. Definitions declare
 * their fields declaratively — the server validates against them and the web app renders the form
 * from them — so adding a scanner never touches the UI (design rule).
 */
import type { ConnectorMode, FindingClass } from "@agentic-security-review/domain";

export type FieldType = "text" | "url" | "number" | "boolean" | "select" | "secret" | "textarea" | "list";

export interface FieldDef {
  key: string;
  label: string;
  type: FieldType;
  required?: boolean;
  placeholder?: string;
  help?: string;
  options?: { value: string; label: string }[];
  default?: unknown;
  /** Only shown when another field has this value. */
  showWhen?: { field: string; equals: unknown };
}

export interface SyncLog { (level: "info" | "warn" | "error", message: string): void }

export interface SyncContext {
  connectorId: string;
  config: Record<string, unknown>;
  secret(field: string): Promise<string | null>;
  log: SyncLog;
  /** Aborted when the run is cancelled or its lease is lost. */
  signal: AbortSignal;
}

export interface SyncResult {
  scans: number;
  findings: number;
  observations: number;
  verdicts: number;
  repositories: string[];
  detail?: Record<string, unknown>;
}

export interface PushMeta { repo: string; commit?: string; branch?: string; filename?: string; findingClass?: FindingClass }

export interface ConnectorDefinition {
  key: string;
  name: string;
  vendor: string;
  mode: ConnectorMode;
  /** commercial | open-source | agentic | source — drives the catalog grouping. */
  category: "commercial" | "open-source" | "agentic" | "source";
  classes: FindingClass[];
  description: string;
  /** "available" = implemented; "preview" = implemented, contract may change; "planned" = catalog only. */
  status: "available" | "preview" | "planned";
  /** Short monogram for the catalog card (no vendor logos are bundled). */
  monogram: string;
  fields: FieldDef[];
  capabilities: { test: boolean; sync: boolean; schedule: boolean; push: boolean; writeBack: boolean };
  /** Tool keys this connector's scans are recorded under (to attribute findings). */
  toolKeys(config: Record<string, unknown>): string[];
  /** Push connectors: accepted artifact formats + the CI snippet shown after creation. */
  push?: { formats: ("sarif" | "fpr" | "hypotheses")[]; ciSnippet(o: { endpoint: string; tokenVar: string; config: Record<string, unknown> }): string };
  /** How to connect a planned tool today (e.g. through SARIF). */
  todayVia?: string;
  test?(ctx: SyncContext): Promise<{ ok: boolean; message: string; detail?: Record<string, unknown> }>;
  sync?(ctx: SyncContext): Promise<SyncResult>;
  ingest?(body: Uint8Array, meta: PushMeta, config: Record<string, unknown>): Promise<SyncResult>;
}

export class ConfigError extends Error {
  constructor(message: string, readonly field?: string) { super(message); }
}
