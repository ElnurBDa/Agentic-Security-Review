/**
 * The Hypothesis Base — Phase 0 data model.
 *
 * A `finding` is the persistent hypothesis (one per logical issue per repo, deduped by a
 * stable fingerprint). An `observation` is one per-scan sighting of it. A `verdict` is an
 * adjudication outcome (Phase 1 writes these; Phase 0 only seeds imported human verdicts).
 *
 * See docs/architecture.md for the full rationale.
 */
import {
  pgTable, pgEnum, uuid, text, integer, doublePrecision, boolean,
  timestamp, jsonb, uniqueIndex, index, primaryKey,
} from "drizzle-orm/pg-core";
import { relations, sql } from "drizzle-orm";
import {
  CONNECTOR_STATUSES, DISPOSITION_MODES, DISPOSITION_STATES, RUN_MODES, RUN_STATUSES, STRATEGY_STATUSES, SYNC_STATUSES,
} from "@agentic-security-review/domain";

// ─── JSON column shapes ──────────────────────────────────────────────────────
export type FindingLocation = {
  file?: string; line?: number; symbol?: string; sink?: string;
  // SCA:
  purl?: string; packageName?: string; version?: string; ecosystem?: string;
};
export type ObservationLocation = {
  file?: string; line?: number; column?: number; region?: string; sink?: string; snippet?: string;
  // SCA component coordinates:
  purl?: string; packageName?: string; version?: string;
};
export type TraceRole = "source" | "passthrough" | "sink" | "unknown";
export type TraceNode = {
  role: TraceRole; file?: string; line?: number; snippet?: string; note?: string;
};
export type EvidenceCitation = { file: string; line?: number; note?: string };
/** Triage state the SOURCE tool holds for this sighting, preserved as reported. Suppression or a
 *  waiver is NOT a human verdict: it says neither that the finding is false nor (on its own) that a
 *  risk was formally accepted. `riskAccepted` is set only when the tool explicitly records an
 *  accepted-risk disposition (no current adapter receives one). */
export type ObservationSourceState = {
  suppressed?: boolean; suppressionReason?: string;
  waived?: boolean; waiverReason?: string;
  riskAccepted?: boolean;
  analysis?: string;   // e.g. Fortify "Analysis" tag value
  status?: string;     // e.g. Sonatype IQ security-issue status
};

// ─── enums ───────────────────────────────────────────────────────────────────
export const sourceKind = pgEnum("source_kind", ["gitlab", "github"]);
export const findingClass = pgEnum("finding_class", [
  "sast", "sca", "secret", "iac", "dast", "container",
]);
export const ingestionSource = pgEnum("ingestion_source", ["file", "api"]);
export const scanStatus = pgEnum("scan_status", ["ingested", "partial", "failed"]);
export const normalizedSeverity = pgEnum("normalized_severity", [
  "critical", "high", "medium", "low", "info",
]);
export const lifecycleStatus = pgEnum("lifecycle_status", [
  "open", "triaged", "resolved", "stale",
]);
export const verdictOutcome = pgEnum("verdict_outcome", [
  "supported_tp", "refuted_fp", "inconclusive", "pending",
  "hardening", // real weakness, not exploitable as deployed → backlog, never auto-closed
]);
export const decidedBy = pgEnum("decided_by", [
  "validation_agent", "adjudicator", "human",
]);
/** What the organisation does about a VALID finding (supported_tp / hardening) — separate from the
 *  technical outcome, so accepted risk or "not fixing" is never recorded as a false positive. */
export const verdictResolution = pgEnum("verdict_resolution", [
  "remediate", "accepted_risk", "deferred", "wont_fix",
]);

// ─── repository ───────────────────────────────────────────────────────────────
export const repository = pgTable("repository", {
  id: uuid("id").primaryKey().defaultRandom(),
  source: sourceKind("source").notNull().default("gitlab"),
  externalId: text("external_id"),                    // e.g. GitLab project id
  pathWithNamespace: text("path_with_namespace").notNull(),
  url: text("url"),
  defaultBranch: text("default_branch"),
  metadata: jsonb("metadata").$type<Record<string, unknown>>().default({}),
  createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  updatedAt: timestamp("updated_at", { withTimezone: true }).notNull().defaultNow(),
}, (t) => [
  uniqueIndex("repository_path_uq").on(t.source, t.pathWithNamespace),
]);

// ─── tool registry (adding a scanner is data, not a migration) ─────────────────
export const tool = pgTable("tool", {
  id: uuid("id").primaryKey().defaultRandom(),
  key: text("key").notNull(),                         // fortify, sonatype, semgrep, ...
  displayName: text("display_name").notNull(),
  kind: findingClass("kind").notNull(),               // default class produced
  adapterKey: text("adapter_key").notNull(),
  defaultSeverityMap: jsonb("default_severity_map").$type<Record<string, string>>().default({}),
  enabled: boolean("enabled").notNull().default(true),
}, (t) => [
  uniqueIndex("tool_key_uq").on(t.key),
]);

// ─── scan (one ingested tool run) ──────────────────────────────────────────────
export const scan = pgTable("scan", {
  id: uuid("id").primaryKey().defaultRandom(),
  repositoryId: uuid("repository_id").notNull().references(() => repository.id, { onDelete: "cascade" }),
  toolId: uuid("tool_id").notNull().references(() => tool.id),
  toolVersion: text("tool_version"),
  scanType: findingClass("scan_type").notNull(),
  commitSha: text("commit_sha"),
  branch: text("branch"),
  ingestionSource: ingestionSource("ingestion_source").notNull(),
  sourceRef: text("source_ref"),                      // filename / SSC appVersionId / pipeline id
  rawArtifactRef: text("raw_artifact_ref"),           // MinIO object key
  scannedAt: timestamp("scanned_at", { withTimezone: true }),
  ingestedAt: timestamp("ingested_at", { withTimezone: true }).notNull().defaultNow(),
  stats: jsonb("stats").$type<Record<string, unknown>>().default({}),
  status: scanStatus("status").notNull().default("ingested"),
}, (t) => [
  index("scan_repo_idx").on(t.repositoryId),
]);

// ─── vulnerability (shared CVE/advisory catalog for SCA) ───────────────────────
export const vulnerability = pgTable("vulnerability", {
  id: uuid("id").primaryKey().defaultRandom(),
  externalId: text("external_id").notNull(),          // CVE-…, GHSA-…, sonatype-…
  cvssVector: text("cvss_vector"),
  cvssScore: doublePrecision("cvss_score"),
  severity: normalizedSeverity("severity"),
  summary: text("summary"),
  cwe: text("cwe").array(),
  references: jsonb("references").$type<unknown[]>().default([]),
  createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
}, (t) => [
  uniqueIndex("vulnerability_external_uq").on(t.externalId),
]);

// ─── finding (the persistent hypothesis / dedup anchor) ────────────────────────
export const finding = pgTable("finding", {
  id: uuid("id").primaryKey().defaultRandom(),
  repositoryId: uuid("repository_id").notNull().references(() => repository.id, { onDelete: "cascade" }),
  fingerprint: text("fingerprint").notNull(),
  fingerprintAlgoVersion: integer("fingerprint_algo_version").notNull().default(1),
  findingClass: findingClass("finding_class").notNull(),
  primaryCwe: text("primary_cwe"),
  category: text("category"),
  title: text("title").notNull(),
  normalizedSeverity: normalizedSeverity("normalized_severity").notNull(),
  primaryLocation: jsonb("primary_location").$type<FindingLocation>(),
  lifecycleStatus: lifecycleStatus("lifecycle_status").notNull().default("open"),
  firstSeenAt: timestamp("first_seen_at", { withTimezone: true }).notNull().defaultNow(),
  lastSeenAt: timestamp("last_seen_at", { withTimezone: true }).notNull().defaultNow(),
  metadata: jsonb("metadata").$type<Record<string, unknown>>().default({}),
}, (t) => [
  uniqueIndex("finding_repo_fingerprint_uq").on(t.repositoryId, t.fingerprint),
  index("finding_class_idx").on(t.findingClass),
  index("finding_severity_idx").on(t.normalizedSeverity),
]);

// ─── observation (one appearance of a finding in a scan) ───────────────────────
export const observation = pgTable("observation", {
  id: uuid("id").primaryKey().defaultRandom(),
  findingId: uuid("finding_id").notNull().references(() => finding.id, { onDelete: "cascade" }),
  scanId: uuid("scan_id").notNull().references(() => scan.id, { onDelete: "cascade" }),
  toolId: uuid("tool_id").notNull().references(() => tool.id),
  toolRuleId: text("tool_rule_id"),                   // Fortify category/subtype, Semgrep rule, CVE
  toolFindingId: text("tool_finding_id"),             // issueInstanceId, SARIF guid, IQ hash
  severityRaw: text("severity_raw"),
  confidenceRaw: doublePrecision("confidence_raw"),
  location: jsonb("location").$type<ObservationLocation>(),
  message: text("message"),
  vulnerabilityId: uuid("vulnerability_id").references(() => vulnerability.id),
  raw: jsonb("raw").$type<Record<string, unknown>>(),  // full tool-native record (nothing lost)
  sourceState: jsonb("source_state").$type<ObservationSourceState>(),
  observedAt: timestamp("observed_at", { withTimezone: true }).notNull().defaultNow(),
}, (t) => [
  index("observation_finding_idx").on(t.findingId),
  index("observation_scan_idx").on(t.scanId),
  uniqueIndex("observation_scan_toolfinding_uq").on(t.scanId, t.toolFindingId),
]);

// ─── code_flow (SAST source→sink trace; the gold for A.V) ──────────────────────
export const codeFlow = pgTable("code_flow", {
  id: uuid("id").primaryKey().defaultRandom(),
  observationId: uuid("observation_id").notNull().references(() => observation.id, { onDelete: "cascade" }),
  ordinal: integer("ordinal").notNull().default(0),
  nodes: jsonb("nodes").$type<TraceNode[]>().notNull().default([]),
}, (t) => [
  index("code_flow_observation_idx").on(t.observationId),
]);

// ─── verdict (Phase-1 output slot; history per finding) ────────────────────────
export const verdict = pgTable("verdict", {
  id: uuid("id").primaryKey().defaultRandom(),
  findingId: uuid("finding_id").notNull().references(() => finding.id, { onDelete: "cascade" }),
  commitSha: text("commit_sha"),
  outcome: verdictOutcome("outcome").notNull().default("pending"),
  decidedBy: decidedBy("decided_by").notNull(),
  confidence: doublePrecision("confidence"),
  reasoning: text("reasoning"),
  evidence: jsonb("evidence").$type<EvidenceCitation[]>().default([]), // "no verdict without a citation"
  /** Auditable evidence provenance for agent verdicts: revision status/sha, per-window blob +
   *  content hash + scan-snippet match, strategy, model, ledger summary. Empty for human verdicts. */
  provenance: jsonb("provenance").$type<Record<string, unknown>>().default({}),
  transcriptRef: text("transcript_ref"),
  /** Who recorded a human verdict: `user:<id>` = an analyst in this app (authenticated principal);
   *  `import:<toolKey>` = audit state imported from a scanner. Null on agent rows and on human rows
   *  imported before this column existed (treated as imports). */
  actor: text("actor"),
  /** Human verdicts only: the decision on a valid finding (null = not decided / not applicable). */
  resolution: verdictResolution("resolution"),
  superseded: boolean("superseded").notNull().default(false),
  createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
}, (t) => [
  index("verdict_finding_idx").on(t.findingId),
  // at most one CURRENT human verdict per finding (re-ingest is idempotent; a changed human label
  // supersedes the old row instead of being dropped); agent verdicts are unconstrained (history).
  uniqueIndex("verdict_one_human_uq").on(t.findingId).where(sql`${t.decidedBy} = 'human' and ${t.superseded} = false`),
]);

// ─── strategy_result (Phase-1 EXPERIMENTS; separate from production verdicts) ──────
export const strategyResult = pgTable("strategy_result", {
  id: uuid("id").primaryKey().defaultRandom(),
  batchLabel: text("batch_label").notNull(),
  findingId: uuid("finding_id").notNull().references(() => finding.id, { onDelete: "cascade" }),
  strategy: text("strategy").notNull(),
  repeat: integer("repeat").notNull().default(0),
  config: jsonb("config").$type<Record<string, unknown>>().default({}),
  model: jsonb("model").$type<Record<string, unknown>>().default({}),
  outcome: verdictOutcome("outcome").notNull(),
  confidence: doublePrecision("confidence"),
  reasoning: text("reasoning"),
  citations: jsonb("citations").$type<EvidenceCitation[]>().default([]),
  signals: jsonb("signals").$type<Record<string, unknown>>().default({}),
  transcriptRef: text("transcript_ref"),
  latencyMs: integer("latency_ms"),
  llmCalls: integer("llm_calls"),
  tokens: integer("tokens"),
  error: text("error"),
  createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
}, (t) => [
  uniqueIndex("strategy_result_cell_uq").on(t.batchLabel, t.findingId, t.strategy, t.repeat),
  index("strategy_result_batch_idx").on(t.batchLabel),
  index("strategy_result_finding_idx").on(t.findingId),
]);

// ─── ground truth (EVALUATION ONLY — never read by production adjudication or disposition) ──────
export const gtLabel = pgEnum("gt_label", [
  "exploitable_tp",          // real, exploitable, actionable
  "valid_not_exploitable",   // real weakness / hardening gap, not exploitable as deployed
  "context_fp",              // pattern present but context makes it safe (control, unreachable, test…)
  "scanner_fp",              // the scanner is simply wrong (no such pattern / wrong match)
  "cannot_determine",
]);
export const gtReviewerRole = pgEnum("gt_reviewer_role", ["primary", "secondary", "adjudicator"]);

/** One reviewer's independent label for a finding, made BLIND to agent outputs. Two reviewers per
 *  finding (+ an adjudicator on disagreement) → consensus label; split is derived, not stored. */
export const groundTruthLabel = pgTable("ground_truth_label", {
  id: uuid("id").primaryKey().defaultRandom(),
  findingId: uuid("finding_id").notNull().references(() => finding.id, { onDelete: "cascade" }),
  reviewer: text("reviewer").notNull(),
  role: gtReviewerRole("role").notNull(),
  label: gtLabel("label").notNull(),
  /** SCA: scanner validity (present-runtime | present-dev-only | not-present | unknown). */
  scaValidity: text("sca_validity"),
  rationale: text("rationale"),
  evidence: jsonb("evidence").$type<EvidenceCitation[]>().default([]),
  commitSha: text("commit_sha"),            // the revision the reviewer read
  blind: boolean("blind").notNull().default(true),
  reviewedAt: timestamp("reviewed_at", { withTimezone: true }).notNull().defaultNow(),
}, (t) => [
  uniqueIndex("gt_label_finding_reviewer_uq").on(t.findingId, t.reviewer),
  index("gt_label_finding_idx").on(t.findingId),
]);

/** Every evaluation run against labels — holdout accesses are auditable (leakage control). */
export const groundTruthEvalLog = pgTable("ground_truth_eval_log", {
  id: uuid("id").primaryKey().defaultRandom(),
  batchLabel: text("batch_label").notNull(),
  split: text("split").notNull(),           // tune | holdout | all
  purpose: text("purpose"),
  summary: jsonb("summary").$type<Record<string, unknown>>().default({}),
  runAt: timestamp("run_at", { withTimezone: true }).notNull().defaultNow(),
});

// ─── analysis_job (durable AI-assessment requests; see docs/analyst-workflow.md#analysis-jobs) ──
export const jobStatus = pgEnum("job_status", [
  "queued", "running", "succeeded", "failed", "cancelled",
  "interrupted", // the worker was lost mid-execution and an automatic retry would be unsafe
]);

/** One requested analysis of one finding. The worker claims it under a lease (attempt = fencing
 *  token); the AI verdict it produces is inserted in the same transaction that finalizes the job
 *  (`result_verdict_id`), so a failed / cancelled / stale attempt never leaves a verdict behind. */
export const analysisJob = pgTable("analysis_job", {
  id: uuid("id").primaryKey().defaultRandom(),
  findingId: uuid("finding_id").notNull().references(() => finding.id, { onDelete: "cascade" }),
  repositoryId: uuid("repository_id").notNull().references(() => repository.id, { onDelete: "cascade" }),
  requestedBy: text("requested_by").notNull(),                 // user:<principal id>
  idempotencyKey: text("idempotency_key").notNull(),           // one per deliberate submission
  retryOf: uuid("retry_of"),                                   // manual retry of an earlier job
  status: jobStatus("status").notNull().default("queued"),
  stage: text("stage").notNull().default("queued"),            // queued | evidence-and-model | finalizing | done
  /** What was asked for, frozen at request time: repository, finding class, scanned commit/branch. */
  target: jsonb("target").$type<Record<string, unknown>>().notNull().default({}),
  /** Execution configuration resolved SERVER-side (strategy, provider, role models). */
  config: jsonb("config").$type<Record<string, unknown>>().notNull().default({}),
  /** Limits in force: per-case caps of the strategy, attempts, lease. */
  limits: jsonb("limits").$type<Record<string, unknown>>().notNull().default({}),
  attempt: integer("attempt").notNull().default(0),
  maxAttempts: integer("max_attempts").notNull().default(2),
  leaseOwner: text("lease_owner"),
  leaseExpiresAt: timestamp("lease_expires_at", { withTimezone: true }),
  heartbeatAt: timestamp("heartbeat_at", { withTimezone: true }),
  progress: jsonb("progress").$type<Record<string, unknown>>().notNull().default({}),
  usage: jsonb("usage").$type<Record<string, unknown>>().notNull().default({}),
  evidence: jsonb("evidence").$type<Record<string, unknown>>().notNull().default({}),
  result: jsonb("result").$type<Record<string, unknown>>().notNull().default({}),
  resultVerdictId: uuid("result_verdict_id").references(() => verdict.id, { onDelete: "set null" }),
  failure: jsonb("failure").$type<Record<string, unknown>>(),
  cancelRequestedAt: timestamp("cancel_requested_at", { withTimezone: true }),
  cancelRequestedBy: text("cancel_requested_by"),
  createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  updatedAt: timestamp("updated_at", { withTimezone: true }).notNull().defaultNow(),
  startedAt: timestamp("started_at", { withTimezone: true }),
  finishedAt: timestamp("finished_at", { withTimezone: true }),
  /** The validation run (bulk scan) this job belongs to; null = a single on-demand assessment. */
  runId: uuid("run_id").references(() => validationRun.id, { onDelete: "set null" }),
}, (t) => [
  uniqueIndex("analysis_job_idempotency_uq").on(t.requestedBy, t.idempotencyKey),
  index("analysis_job_run_idx").on(t.runId, t.status),
  // at most one active job per finding: a repeated submission cannot queue duplicate work
  uniqueIndex("analysis_job_one_active_uq").on(t.findingId).where(sql`${t.status} in ('queued', 'running')`),
  index("analysis_job_status_idx").on(t.status, t.createdAt),
  index("analysis_job_finding_idx").on(t.findingId),
]);

// ═══ control plane (connectors · strategies · runs · disposition · dashboard) ═════════════════
// See docs/architecture.md#control-plane and decisions design rule–design rule. Enum values come from
// @agentic-security-review/domain — the single runtime source the web app also reads.

export const connectorStatus = pgEnum("connector_status", CONNECTOR_STATUSES);
export const syncStatus = pgEnum("sync_status", SYNC_STATUSES);
export const strategyStatus = pgEnum("strategy_status", STRATEGY_STATUSES);
export const runStatus = pgEnum("run_status", RUN_STATUSES);
export const runMode = pgEnum("run_mode", RUN_MODES);
export const dispositionMode = pgEnum("disposition_mode", DISPOSITION_MODES);
export const dispositionState = pgEnum("disposition_state", DISPOSITION_STATES);

/** A configured scanner / source integration. The connector *type* (fields, capabilities, sync code)
 *  is a definition in services/control-plane/src/connectors — adding a scanner is code there plus a
 *  row here, never a migration. Secrets live in connector_secret, encrypted. */
export const connector = pgTable("connector", {
  id: uuid("id").primaryKey().defaultRandom(),
  definitionKey: text("definition_key").notNull(),           // e.g. fortify-ssc | sonatype-iq | sarif | agentic-reviewer
  name: text("name").notNull(),
  enabled: boolean("enabled").notNull().default(true),
  /** Non-secret settings, validated against the definition's fields. */
  config: jsonb("config").$type<Record<string, unknown>>().notNull().default({}),
  /** 5-field cron for pull connectors; null = manual / push only. */
  schedule: text("schedule"),
  status: connectorStatus("status").notNull().default("never_synced"),
  lastSyncAt: timestamp("last_sync_at", { withTimezone: true }),
  lastSyncStatus: text("last_sync_status"),
  lastError: text("last_error"),
  /** Push / agentic connectors: SHA-256 of the CI ingest token (the token is shown once). */
  ingestTokenSha256: text("ingest_token_sha256"),
  ingestTokenHint: text("ingest_token_hint"),
  /** Repositories a push token may write (same grammar as auth repo grants). */
  repoGrants: text("repo_grants").array().notNull().default(sql`'{}'::text[]`),
  createdBy: text("created_by").notNull(),
  createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  updatedAt: timestamp("updated_at", { withTimezone: true }).notNull().defaultNow(),
}, (t) => [
  uniqueIndex("connector_name_uq").on(t.name),
  uniqueIndex("connector_ingest_token_uq").on(t.ingestTokenSha256),
]);

/** One encrypted secret field of a connector (AES-256-GCM; the key never reaches the database). */
export const connectorSecret = pgTable("connector_secret", {
  connectorId: uuid("connector_id").notNull().references(() => connector.id, { onDelete: "cascade" }),
  field: text("field").notNull(),
  ciphertext: text("ciphertext").notNull(),                  // base64
  iv: text("iv").notNull(),                                  // base64, 12 bytes
  tag: text("tag").notNull(),                                // base64, 16 bytes
  keyId: text("key_id").notNull(),                           // which master key encrypted it (rotation)
  hint: text("hint"),                                        // last 4 characters, for display
  updatedBy: text("updated_by").notNull(),
  updatedAt: timestamp("updated_at", { withTimezone: true }).notNull().defaultNow(),
}, (t) => [primaryKey({ columns: [t.connectorId, t.field] })]);

/** One connector synchronisation (pull, push receipt, or connection test), claimed under a lease. */
export const syncRun = pgTable("sync_run", {
  id: uuid("id").primaryKey().defaultRandom(),
  connectorId: uuid("connector_id").notNull().references(() => connector.id, { onDelete: "cascade" }),
  trigger: text("trigger").notNull(),                        // manual | schedule | push | test
  status: syncStatus("status").notNull().default("queued"),
  requestedBy: text("requested_by").notNull(),
  attempt: integer("attempt").notNull().default(0),
  leaseOwner: text("lease_owner"),
  leaseExpiresAt: timestamp("lease_expires_at", { withTimezone: true }),
  stats: jsonb("stats").$type<Record<string, unknown>>().notNull().default({}),
  log: jsonb("log").$type<{ at: string; level: "info" | "warn" | "error"; message: string }[]>().notNull().default([]),
  error: text("error"),
  createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  startedAt: timestamp("started_at", { withTimezone: true }),
  finishedAt: timestamp("finished_at", { withTimezone: true }),
}, (t) => [
  index("sync_run_status_idx").on(t.status, t.createdAt),
  index("sync_run_connector_idx").on(t.connectorId, t.createdAt),
]);

/** A composed strategy (graph). Drafts are experiment-only; production needs a passing benchmark
 *  and an admin promotion (design rule). The key is `graph:<slug>` and never shadows a built-in. */
export const strategyDef = pgTable("strategy_def", {
  id: uuid("id").primaryKey().defaultRandom(),
  key: text("key").notNull(),
  name: text("name").notNull(),
  description: text("description"),
  status: strategyStatus("status").notNull().default("draft"),
  version: integer("version").notNull().default(1),
  graph: jsonb("graph").$type<Record<string, unknown>>().notNull(),
  basedOn: text("based_on"),                                 // built-in key or another graph key
  /** Latest benchmark: { runId, batchLabel, metrics, thresholds, passed, at }. */
  benchmark: jsonb("benchmark").$type<Record<string, unknown>>(),
  promotedBy: text("promoted_by"),
  promotedAt: timestamp("promoted_at", { withTimezone: true }),
  createdBy: text("created_by").notNull(),
  createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  updatedAt: timestamp("updated_at", { withTimezone: true }).notNull().defaultNow(),
}, (t) => [uniqueIndex("strategy_def_key_uq").on(t.key)]);

/** Immutable snapshot of a strategy graph at each benchmark / promotion (what a verdict ran). */
export const strategyDefVersion = pgTable("strategy_def_version", {
  id: uuid("id").primaryKey().defaultRandom(),
  strategyId: uuid("strategy_id").notNull().references(() => strategyDef.id, { onDelete: "cascade" }),
  version: integer("version").notNull(),
  graph: jsonb("graph").$type<Record<string, unknown>>().notNull(),
  note: text("note"),
  createdBy: text("created_by").notNull(),
  createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
}, (t) => [uniqueIndex("strategy_def_version_uq").on(t.strategyId, t.version)]);

/** Routing policy: which strategy + model adjudicates which hypothesis (first matching rule wins). */
export const playbook = pgTable("playbook", {
  id: uuid("id").primaryKey().defaultRandom(),
  key: text("key").notNull(),
  name: text("name").notNull(),
  description: text("description"),
  rules: jsonb("rules").$type<Record<string, unknown>[]>().notNull().default([]),
  fallback: jsonb("fallback").$type<Record<string, unknown>>().notNull(),
  isDefault: boolean("is_default").notNull().default(false),
  builtIn: boolean("built_in").notNull().default(false),
  createdBy: text("created_by").notNull(),
  createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  updatedAt: timestamp("updated_at", { withTimezone: true }).notNull().defaultNow(),
}, (t) => [
  uniqueIndex("playbook_key_uq").on(t.key),
  uniqueIndex("playbook_one_default_uq").on(t.isDefault).where(sql`${t.isDefault} = true`),
]);

/** A validation run — a playbook applied to a scope of hypotheses, fanned out into analysis_jobs. */
export const validationRun = pgTable("validation_run", {
  id: uuid("id").primaryKey().defaultRandom(),
  name: text("name").notNull(),
  mode: runMode("mode").notNull().default("production"),
  status: runStatus("status").notNull().default("queued"),
  /** What was selected: filters and/or explicit finding ids, as submitted (re-runnable). */
  scope: jsonb("scope").$type<Record<string, unknown>>().notNull().default({}),
  /** Resolved server-side: playbook snapshot, model, per-strategy counts, estimate, skipped findings. */
  plan: jsonb("plan").$type<Record<string, unknown>>().notNull().default({}),
  /** experiment / benchmark runs write strategy_result under this batch label. */
  batchLabel: text("batch_label"),
  budget: jsonb("budget").$type<Record<string, unknown>>().notNull().default({}),
  requestedBy: text("requested_by").notNull(),
  cancelRequestedAt: timestamp("cancel_requested_at", { withTimezone: true }),
  cancelRequestedBy: text("cancel_requested_by"),
  error: text("error"),
  createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  updatedAt: timestamp("updated_at", { withTimezone: true }).notNull().defaultNow(),
  startedAt: timestamp("started_at", { withTimezone: true }),
  finishedAt: timestamp("finished_at", { withTimezone: true }),
}, (t) => [index("validation_run_status_idx").on(t.status, t.createdAt)]);

/** Disposition policy: ordered rules → action, under server-enforced rails (design rule). One is active. */
export const dispositionPolicy = pgTable("disposition_policy", {
  id: uuid("id").primaryKey().defaultRandom(),
  name: text("name").notNull(),
  description: text("description"),
  active: boolean("active").notNull().default(false),
  mode: dispositionMode("mode").notNull().default("shadow"),
  /** No auto-close at or above this severity, whatever a rule says (rail; default medium). */
  floor: normalizedSeverity("floor").notNull().default("medium"),
  minConfidence: doublePrecision("min_confidence").notNull().default(0.7),
  rules: jsonb("rules").$type<Record<string, unknown>[]>().notNull().default([]),
  version: integer("version").notNull().default(1),
  updatedBy: text("updated_by").notNull(),
  createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  updatedAt: timestamp("updated_at", { withTimezone: true }).notNull().defaultNow(),
}, (t) => [uniqueIndex("disposition_policy_one_active_uq").on(t.active).where(sql`${t.active} = true`)]);

/** What the policy decided for one AI verdict, and what happened (shadow / approval / execution). */
export const dispositionAction = pgTable("disposition_action", {
  id: uuid("id").primaryKey().defaultRandom(),
  verdictId: uuid("verdict_id").notNull().references(() => verdict.id, { onDelete: "cascade" }),
  findingId: uuid("finding_id").notNull().references(() => finding.id, { onDelete: "cascade" }),
  repositoryId: uuid("repository_id").notNull().references(() => repository.id, { onDelete: "cascade" }),
  runId: uuid("run_id").references(() => validationRun.id, { onDelete: "set null" }),
  jobId: uuid("job_id"),
  policyId: uuid("policy_id").references(() => dispositionPolicy.id, { onDelete: "set null" }),
  policyVersion: integer("policy_version"),
  ruleId: text("rule_id"),
  /** The action the matching rule asked for, and the one in force after the rails. */
  requested: text("requested").notNull(),
  effective: text("effective").notNull(),
  rails: jsonb("rails").$type<{ rail: string; detail: string }[]>().notNull().default([]),
  route: text("route").notNull(),                            // planDisposition route
  source: text("source").notNull(),                          // fortify-ssc | sonatype-iq | oss | unknown
  state: dispositionState("state").notNull(),
  plan: jsonb("plan").$type<Record<string, unknown>>().notNull().default({}),
  result: jsonb("result").$type<Record<string, unknown>>(),
  decidedBy: text("decided_by"),
  decidedAt: timestamp("decided_at", { withTimezone: true }),
  decisionNote: text("decision_note"),
  executedAt: timestamp("executed_at", { withTimezone: true }),
  createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  updatedAt: timestamp("updated_at", { withTimezone: true }).notNull().defaultNow(),
}, (t) => [
  uniqueIndex("disposition_action_verdict_uq").on(t.verdictId),
  index("disposition_action_state_idx").on(t.state, t.createdAt),
  index("disposition_action_finding_idx").on(t.findingId),
]);

/** Strategy × model metrics per batch — captured from permitted runs so the dashboard does not
 *  recompute every cell. */
export const benchmarkSnapshot = pgTable("benchmark_snapshot", {
  id: uuid("id").primaryKey().defaultRandom(),
  label: text("label").notNull(),
  model: text("model").notNull(),
  source: text("source").notNull(),                          // archive | live
  runId: uuid("run_id").references(() => validationRun.id, { onDelete: "set null" }),
  findings: integer("findings").notNull().default(0),
  cells: integer("cells").notNull().default(0),
  knownFp: integer("known_fp").notNull().default(0),
  metrics: jsonb("metrics").$type<Record<string, unknown>[]>().notNull().default([]),
  agreement: jsonb("agreement").$type<Record<string, unknown>>().notNull().default({}),
  extras: jsonb("extras").$type<Record<string, unknown>>().notNull().default({}),
  capturedAt: timestamp("captured_at", { withTimezone: true }).notNull().defaultNow(),
}, (t) => [uniqueIndex("benchmark_snapshot_label_uq").on(t.label)]);

/** Append-only record of consequential actions taken through the control plane. */
export const auditEvent = pgTable("audit_event", {
  id: uuid("id").primaryKey().defaultRandom(),
  actor: text("actor").notNull(),
  action: text("action").notNull(),
  targetType: text("target_type").notNull(),
  targetId: text("target_id"),
  detail: jsonb("detail").$type<Record<string, unknown>>().notNull().default({}),
  createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
}, (t) => [index("audit_event_created_idx").on(t.createdAt)]);

/** Global switches (live write-back kill switch, worker concurrency, …). */
export const appSetting = pgTable("app_setting", {
  key: text("key").primaryKey(),
  value: jsonb("value").$type<unknown>().notNull(),
  updatedBy: text("updated_by").notNull(),
  updatedAt: timestamp("updated_at", { withTimezone: true }).notNull().defaultNow(),
});

// ─── relations ─────────────────────────────────────────────────────────────────
export const repositoryRelations = relations(repository, ({ many }) => ({
  scans: many(scan),
  findings: many(finding),
}));
export const scanRelations = relations(scan, ({ one, many }) => ({
  repository: one(repository, { fields: [scan.repositoryId], references: [repository.id] }),
  tool: one(tool, { fields: [scan.toolId], references: [tool.id] }),
  observations: many(observation),
}));
export const findingRelations = relations(finding, ({ one, many }) => ({
  repository: one(repository, { fields: [finding.repositoryId], references: [repository.id] }),
  observations: many(observation),
  verdicts: many(verdict),
}));
export const observationRelations = relations(observation, ({ one, many }) => ({
  finding: one(finding, { fields: [observation.findingId], references: [finding.id] }),
  scan: one(scan, { fields: [observation.scanId], references: [scan.id] }),
  tool: one(tool, { fields: [observation.toolId], references: [tool.id] }),
  vulnerability: one(vulnerability, { fields: [observation.vulnerabilityId], references: [vulnerability.id] }),
  codeFlows: many(codeFlow),
}));

export const toolRelations = relations(tool, ({ many }) => ({
  observations: many(observation),
}));
export const codeFlowRelations = relations(codeFlow, ({ one }) => ({
  observation: one(observation, { fields: [codeFlow.observationId], references: [observation.id] }),
}));
export const verdictRelations = relations(verdict, ({ one }) => ({
  finding: one(finding, { fields: [verdict.findingId], references: [finding.id] }),
}));

export const connectorRelations = relations(connector, ({ many }) => ({
  secrets: many(connectorSecret),
  syncRuns: many(syncRun),
}));
export const connectorSecretRelations = relations(connectorSecret, ({ one }) => ({
  connector: one(connector, { fields: [connectorSecret.connectorId], references: [connector.id] }),
}));
export const syncRunRelations = relations(syncRun, ({ one }) => ({
  connector: one(connector, { fields: [syncRun.connectorId], references: [connector.id] }),
}));
export const strategyDefRelations = relations(strategyDef, ({ many }) => ({
  versions: many(strategyDefVersion),
}));
export const strategyDefVersionRelations = relations(strategyDefVersion, ({ one }) => ({
  strategy: one(strategyDef, { fields: [strategyDefVersion.strategyId], references: [strategyDef.id] }),
}));
export const validationRunRelations = relations(validationRun, ({ many }) => ({
  jobs: many(analysisJob),
}));
export const analysisJobRelations = relations(analysisJob, ({ one }) => ({
  run: one(validationRun, { fields: [analysisJob.runId], references: [validationRun.id] }),
  finding: one(finding, { fields: [analysisJob.findingId], references: [finding.id] }),
}));
export const dispositionActionRelations = relations(dispositionAction, ({ one }) => ({
  verdict: one(verdict, { fields: [dispositionAction.verdictId], references: [verdict.id] }),
  finding: one(finding, { fields: [dispositionAction.findingId], references: [finding.id] }),
  policy: one(dispositionPolicy, { fields: [dispositionAction.policyId], references: [dispositionPolicy.id] }),
}));
