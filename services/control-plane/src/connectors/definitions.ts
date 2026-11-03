/**
 * The connector catalog. Pull connectors wrap the existing Phase-0 adapters (no tool-specific
 * parsing lives here); push connectors accept the CI artifact; the agentic connector is the
 * Phase-2 hypothesis contract. "planned" entries are catalog-only and say how to connect today.
 */
import { t } from "elysia";
import { Value } from "@sinclair/typebox/value";
import type { FindingClass } from "@agentic-security-review/domain";
import { persistParsedScan, type IngestStats } from "@agentic-security-review/ingestion/pipeline";
import { withRevision } from "@agentic-security-review/ingestion/revision";
import { makeArtifactStore } from "@agentic-security-review/ingestion/storage";
import { SarifAdapter } from "@agentic-security-review/ingestion/adapters/sarif";
import { FortifyFprAdapter } from "@agentic-security-review/ingestion/adapters/fortify-fpr";
import { FortifySscAdapter, SscClient } from "@agentic-security-review/ingestion/adapters/fortify-ssc";
import { IqClient, SonatypeIqAdapter } from "@agentic-security-review/ingestion/adapters/sonatype-iq";
import type { CanonicalObservation, ParsedScan } from "@agentic-security-review/ingestion/adapters/types";
import { ConfigError, type ConnectorDefinition, type PushMeta, type SyncContext, type SyncResult } from "./types.ts";

const str = (v: unknown) => (typeof v === "string" ? v.trim() : "");
const list = (v: unknown) => (Array.isArray(v) ? v.map(String).map((s) => s.trim()).filter(Boolean) : []);

async function persistAll(scans: ParsedScan[], ctx?: SyncContext, store = false): Promise<SyncResult> {
  const out: SyncResult = { scans: 0, findings: 0, observations: 0, verdicts: 0, repositories: [] };
  const repos = new Set<string>();
  for (const s of scans) {
    if (ctx?.signal.aborted) throw new Error("sync cancelled");
    const st: IngestStats = await persistParsedScan(s, store ? makeArtifactStore() : undefined);
    out.scans++; out.findings += st.findings; out.observations += st.observations; out.verdicts += st.verdicts;
    repos.add(s.repository.pathWithNamespace);
    ctx?.log("info", `${s.repository.pathWithNamespace} · ${s.scan.toolKey}: ${st.observations} observations, ${st.findings} new findings`);
  }
  out.repositories = [...repos];
  return out;
}

const ciSnippet = (o: { endpoint: string; tokenVar: string }, artifact: string, contentType: string) => `agentic-security-review-push:
  stage: .post
  image: curlimages/curl:latest
  script:
    - >
      [ -f ${artifact} ] &&
      curl -sS --fail-with-body -X POST
      -H "Authorization: Bearer $${o.tokenVar}"
      -H "Content-Type: ${contentType}"
      "${o.endpoint}?repo=$CI_PROJECT_PATH&commit=$CI_COMMIT_SHA&branch=$CI_COMMIT_REF_NAME"
      --data-binary @${artifact} || true
  rules:
    - when: always`;

// ─── Fortify SSC (pull) ─────────────────────────────────────────────────────────
const fortifySsc: ConnectorDefinition = {
  key: "fortify-ssc", name: "Fortify Software Security Center", vendor: "OpenText", mode: "pull", category: "commercial",
  classes: ["sast", "sca"], status: "available", monogram: "FY",
  description: "Pulls Fortify SAST issues, audit state and (optionally) the FPR dataflow traces from SSC. Analyst \"Not an Issue\" labels import as human verdicts.",
  fields: [
    { key: "baseUrl", label: "SSC API base URL", type: "url", required: true, help: "The /api/v1 base — not the SPA URL." },
    { key: "token", label: "FortifyToken", type: "secret", required: true, help: "A CIToken / UnifiedLoginToken (base64), sent as Authorization: FortifyToken …" },
    { key: "projectVersionIds", label: "Project versions", type: "list", placeholder: "10041, 10052", help: "Empty = every version the token can see." },
    { key: "fetchTraces", label: "Download FPRs for dataflow traces", type: "boolean", default: true, help: "The SSC API does not expose traces; the FPR does (slower)." },
    { key: "enrichDetails", label: "Fetch issue details (sink, audit tags)", type: "boolean", default: true },
    { key: "tlsVerify", label: "Verify TLS", type: "boolean", default: true, help: "Prefer NODE_EXTRA_CA_CERTS over disabling verification." },
  ],
  capabilities: { test: true, sync: true, schedule: true, push: false, writeBack: true },
  toolKeys: () => ["fortify-ssc", "fortify-fpr"],
  async test(ctx) {
    const token = await ctx.secret("token");
    if (!token) return { ok: false, message: "No token stored." };
    const client = new SscClient({ baseUrl: str(ctx.config.baseUrl), token, rejectUnauthorized: ctx.config.tlsVerify !== false });
    const pvs = (await client.listProjectVersions()).data;
    return { ok: true, message: `Connected — ${pvs.length} project versions visible.`, detail: { projectVersions: pvs.length } };
  },
  async sync(ctx) {
    const token = await ctx.secret("token");
    if (!token) throw new ConfigError("No FortifyToken stored", "token");
    const config = { baseUrl: str(ctx.config.baseUrl), token, rejectUnauthorized: ctx.config.tlsVerify !== false };
    const ids = list(ctx.config.projectVersionIds).map(Number).filter(Number.isFinite);
    const scans = await new FortifySscAdapter({ config, projectVersionIds: ids.length ? ids : undefined, enrichDetails: ctx.config.enrichDetails !== false }).parseApi();
    ctx.log("info", `SSC returned ${scans.length} project-version scans`);
    const res = await persistAll(scans, ctx);
    if (ctx.config.fetchTraces !== false) {
      const client = new SscClient(config);
      for (const s of scans) {
        const pvid = Number(/(\d+)/.exec(s.scan.sourceRef ?? "")?.[1]);
        if (!Number.isFinite(pvid)) continue;
        try {
          const bytes = await client.downloadCurrentFpr(pvid);
          const fpr = await new FortifyFprAdapter().parseFile(bytes, { filename: `ssc-pv-${pvid}.fpr`, repoName: s.repository.pathWithNamespace });
          const r = await persistAll([fpr], ctx, true);
          res.observations += r.observations;
        } catch (e) { ctx.log("warn", `FPR for pv ${pvid}: ${e instanceof Error ? e.message : e}`); }
      }
    }
    return res;
  },
};

// ─── Sonatype IQ (pull) ─────────────────────────────────────────────────────────
const sonatypeIq: ConnectorDefinition = {
  key: "sonatype-iq", name: "Sonatype IQ / Lifecycle", vendor: "Sonatype", mode: "pull", category: "commercial",
  classes: ["sca"], status: "available", monogram: "IQ",
  description: "Pulls per-CVE dependency findings (CVSS, CWE, direct/transitive) into the CVE catalog. IQ status (Not Applicable / Confirmed) imports as human verdicts; waivers as source state.",
  fields: [
    { key: "baseUrl", label: "IQ server URL", type: "url", required: true },
    { key: "username", label: "User-token code", type: "secret", required: true },
    { key: "password", label: "User-token passcode", type: "secret", required: true },
    { key: "applications", label: "Application public ids", type: "list", placeholder: "payments-api, example-app", help: "Empty = all applications." },
  ],
  capabilities: { test: true, sync: true, schedule: true, push: false, writeBack: true },
  toolKeys: () => ["sonatype-iq"],
  async test(ctx) {
    const [u, p] = [await ctx.secret("username"), await ctx.secret("password")];
    if (!u || !p) return { ok: false, message: "User token not stored." };
    const apps = await new IqClient({ baseUrl: str(ctx.config.baseUrl), username: u, password: p }).listApplications();
    return { ok: true, message: `Connected — ${apps.applications.length} applications.`, detail: { applications: apps.applications.length } };
  },
  async sync(ctx) {
    const [u, p] = [await ctx.secret("username"), await ctx.secret("password")];
    if (!u || !p) throw new ConfigError("IQ user token not stored", "username");
    const ids = list(ctx.config.applications);
    const scans = await new SonatypeIqAdapter({ config: { baseUrl: str(ctx.config.baseUrl), username: u, password: p }, publicIds: ids.length ? ids : undefined }).parseApi();
    return persistAll(scans, ctx);
  },
};

// ─── SARIF push (any OSS / CE / commercial tool that emits SARIF) ──────────────
const SARIF_TOOLS = [
  { value: "semgrep", label: "Semgrep" }, { value: "codeql", label: "CodeQL" }, { value: "gosec", label: "gosec" },
  { value: "bandit", label: "Bandit" }, { value: "trivy", label: "Trivy" }, { value: "gitleaks", label: "gitleaks" },
  { value: "checkov", label: "Checkov" }, { value: "eslint-security", label: "ESLint (security)" }, { value: "other", label: "Other SARIF producer" },
];
const sarif: ConnectorDefinition = {
  key: "sarif", name: "SARIF (any scanner)", vendor: "OASIS SARIF 2.1", mode: "push", category: "open-source",
  classes: ["sast", "secret", "iac", "container", "sca"], status: "available", monogram: "SF",
  description: "One connector, many tools: Semgrep, CodeQL, gosec, Bandit, Trivy, gitleaks, Checkov… CI posts the SARIF after the scan; dataflow traces, CWE and security-severity are kept.",
  fields: [
    { key: "tool", label: "Scanner", type: "select", required: true, default: "semgrep", options: SARIF_TOOLS },
    { key: "findingClass", label: "Default finding class", type: "select", default: "sast", options: [{ value: "sast", label: "SAST" }, { value: "secret", label: "Secret" }, { value: "iac", label: "IaC" }, { value: "container", label: "Container" }], help: "CVE/GHSA rule ids are detected as SCA automatically." },
    { key: "artifact", label: "Artifact path in CI", type: "text", default: "report.sarif" },
  ],
  capabilities: { test: false, sync: false, schedule: false, push: true, writeBack: false },
  toolKeys: (c) => [str(c.tool) && str(c.tool) !== "other" ? str(c.tool) : "sarif"],
  push: { formats: ["sarif"], ciSnippet: (o) => ciSnippet(o, str(o.config.artifact) || "report.sarif", "application/sarif+json") },
  async ingest(body, meta, config) {
    const parsed = await new SarifAdapter().parseFile(body, { repoName: meta.repo, filename: meta.filename ?? "upload.sarif", findingClass: meta.findingClass ?? ((str(config.findingClass) || undefined) as FindingClass | undefined) });
    return persistAll([withRevision(parsed, { commit: meta.commit, branch: meta.branch })], undefined, true);
  },
};

// ─── Fortify FPR push (from a CI-run sourceanalyzer) ────────────────────────────
const fortifyFpr: ConnectorDefinition = {
  key: "fortify-fpr", name: "Fortify FPR upload", vendor: "OpenText", mode: "push", category: "commercial",
  classes: ["sast"], status: "available", monogram: "FP",
  description: "CI posts the .fpr produced by sourceanalyzer; full source→sink traces and audit.xml labels are parsed and merged onto SSC findings by InstanceID.",
  fields: [{ key: "artifact", label: "Artifact path in CI", type: "text", default: "$CI_PROJECT_ID.fpr" }],
  capabilities: { test: false, sync: false, schedule: false, push: true, writeBack: false },
  toolKeys: () => ["fortify-fpr"],
  push: { formats: ["fpr"], ciSnippet: (o) => ciSnippet(o, str(o.config.artifact) || "$CI_PROJECT_ID.fpr", "application/octet-stream") },
  async ingest(body, meta) {
    const parsed = await new FortifyFprAdapter().parseFile(body, { repoName: meta.repo, filename: meta.filename ?? "upload.fpr" });
    return persistAll([withRevision(parsed, { commit: meta.commit, branch: meta.branch })], undefined, true);
  },
};

// ─── GitLab (source of code + repository discovery) ─────────────────────────────
const gitlab: ConnectorDefinition = {
  key: "gitlab", name: "GitLab", vendor: "GitLab", mode: "source", category: "source",
  classes: [], status: "available", monogram: "GL",
  description: "Where the validation agents read code (pinned to the scanned commit) and how scanner app names are mapped to real projects.",
  fields: [
    { key: "baseUrl", label: "GitLab URL", type: "url", required: true },
    { key: "token", label: "Access token (read_api, read_repository)", type: "secret", required: true },
  ],
  capabilities: { test: true, sync: false, schedule: false, push: false, writeBack: false },
  toolKeys: () => [],
  async test(ctx) {
    const token = await ctx.secret("token");
    if (!token) return { ok: false, message: "No token stored." };
    const res = await fetch(`${str(ctx.config.baseUrl)}/api/v4/version`, { headers: { "PRIVATE-TOKEN": token }, signal: ctx.signal });
    if (!res.ok) return { ok: false, message: `GitLab answered HTTP ${res.status}.` };
    const v = (await res.json()) as { version?: string };
    return { ok: true, message: `Connected — GitLab ${v.version ?? "?"}.`, detail: v as Record<string, unknown> };
  },
};

// ─── Phase-2 agentic reviewer (hypothesis push contract) ────────────────────────
export const HypothesisPush = t.Object({
  repository: t.Optional(t.String({ maxLength: 300 })),
  commit: t.Optional(t.String({ maxLength: 64 })),
  branch: t.Optional(t.String({ maxLength: 200 })),
  agent: t.Object({ name: t.String({ minLength: 1, maxLength: 80, pattern: "^[A-Za-z0-9._-]+$" }), version: t.Optional(t.String({ maxLength: 40 })), model: t.Optional(t.String({ maxLength: 80 })) }),
  hypotheses: t.Array(t.Object({
    id: t.String({ minLength: 1, maxLength: 200 }),
    title: t.String({ minLength: 1, maxLength: 300 }),
    category: t.Optional(t.String({ maxLength: 200 })),
    cwe: t.Optional(t.String({ pattern: "^CWE-\\d+$" })),
    severity: t.Union([t.Literal("critical"), t.Literal("high"), t.Literal("medium"), t.Literal("low"), t.Literal("info")]),
    findingClass: t.Optional(t.Union([t.Literal("sast"), t.Literal("secret"), t.Literal("iac")])),
    file: t.String({ minLength: 1, maxLength: 500 }),
    line: t.Optional(t.Integer({ minimum: 1 })),
    snippet: t.Optional(t.String({ maxLength: 2000 })),
    rationale: t.Optional(t.String({ maxLength: 4000 })),
    trace: t.Optional(t.Array(t.Object({
      role: t.Union([t.Literal("source"), t.Literal("passthrough"), t.Literal("sink"), t.Literal("unknown")]),
      file: t.String({ maxLength: 500 }), line: t.Optional(t.Integer({ minimum: 1 })), snippet: t.Optional(t.String({ maxLength: 2000 })), note: t.Optional(t.String({ maxLength: 500 })),
    }), { maxItems: 50 })),
  }), { maxItems: 5000 }),
});

const agentic: ConnectorDefinition = {
  key: "agentic-reviewer", name: "Agentic code reviewer (Phase 2)", vendor: "Agentic Security Review", mode: "agentic", category: "agentic",
  classes: ["sast", "secret", "iac"], status: "preview", monogram: "AI",
  description: "The Phase-2 recon→review chain generates hypotheses from code and pushes them here; they enter the same Hypothesis Base and are validated like any scanner's findings.",
  fields: [
    { key: "agentName", label: "Agent name", type: "text", required: true, default: "code-review", help: "Recorded as the tool key agentic:<name>." },
    { key: "scope", label: "Review scope notes", type: "textarea", placeholder: "Python services · injection + authz specialists" },
  ],
  capabilities: { test: false, sync: false, schedule: false, push: true, writeBack: false },
  toolKeys: (c) => [`agentic:${str(c.agentName) || "code-review"}`],
  push: { formats: ["hypotheses"], ciSnippet: (o) => `# POST hypotheses (JSON) — contract: GET /api/connectors/contracts/hypotheses
curl -sS --fail-with-body -X POST \\
  -H "Authorization: Bearer $${o.tokenVar}" -H "Content-Type: application/json" \\
  "${o.endpoint}?repo=$CI_PROJECT_PATH&commit=$CI_COMMIT_SHA&branch=$CI_COMMIT_REF_NAME" \\
  --data-binary @hypotheses.json` },
  async ingest(body, meta, config) {
    const json = JSON.parse(new TextDecoder().decode(body));
    if (!Value.Check(HypothesisPush, json)) {
      const first = [...Value.Errors(HypothesisPush, json)][0];
      throw new ConfigError(`hypotheses payload invalid at ${first?.path ?? "/"}: ${first?.message ?? "schema mismatch"}`);
    }
    const name = json.agent.name || str(config.agentName) || "code-review";
    const observations: CanonicalObservation[] = json.hypotheses.map((h) => ({
      findingClass: h.findingClass ?? "sast", title: h.title, category: h.category ?? h.title, cwe: h.cwe,
      normalizedSeverity: h.severity, severityRaw: h.severity, toolRuleId: h.category ?? h.title, toolFindingId: h.id,
      message: h.rationale, findingLocation: { file: h.file, line: h.line }, location: { file: h.file, line: h.line, snippet: h.snippet },
      codeFlows: h.trace?.length ? [h.trace] : undefined,
      fingerprintHints: { sink: h.snippet?.slice(0, 80) ?? `${h.file}:${h.line ?? 0}` },
      raw: { agent: json.agent, hypothesis: h },
    }));
    const ps: ParsedScan = {
      repository: { source: "gitlab", pathWithNamespace: meta.repo },
      scan: { toolKey: `agentic:${name}`, adapterKey: "agentic", toolVersion: json.agent.version, scanType: "sast", ingestionSource: "api", sourceRef: `agentic:${name}`, commitSha: meta.commit ?? json.commit, branch: meta.branch ?? json.branch, scannedAt: new Date(), stats: { model: json.agent.model } },
      observations,
    };
    return persistAll([ps]);
  },
};

// ─── planned (catalog only — connect today through SARIF) ───────────────────────
const planned = (key: string, name: string, vendor: string, monogram: string, classes: FindingClass[], category: "commercial" | "open-source", description: string): ConnectorDefinition => ({
  key, name, vendor, mode: "pull", category, classes, status: "planned", monogram, description, fields: [],
  capabilities: { test: false, sync: false, schedule: false, push: false, writeBack: false }, toolKeys: () => [key],
  todayVia: "Export SARIF from the tool and add a SARIF connector — findings land in the same Hypothesis Base today.",
});

export const CONNECTOR_DEFINITIONS: readonly ConnectorDefinition[] = [
  fortifySsc, sonatypeIq, fortifyFpr, sarif, agentic, gitlab,
  planned("checkmarx-one", "Checkmarx One", "Checkmarx", "CX", ["sast", "sca"], "commercial", "SAST + SCA via the Checkmarx One API."),
  planned("veracode", "Veracode", "Veracode", "VC", ["sast", "sca"], "commercial", "Static analysis + SCA via the Veracode Findings API."),
  planned("snyk", "Snyk Code / Open Source", "Snyk", "SN", ["sast", "sca", "container"], "commercial", "Snyk projects and issues API."),
  planned("sonarqube", "SonarQube", "SonarSource", "SQ", ["sast"], "open-source", "Security hotspots and vulnerabilities via the Web API."),
];

export const definitionOf = (key: string) => CONNECTOR_DEFINITIONS.find((d) => d.key === key);

/** Public catalog shape (no functions). */
export function catalogEntry(d: ConnectorDefinition) {
  return {
    key: d.key, name: d.name, vendor: d.vendor, mode: d.mode, category: d.category, classes: d.classes, description: d.description,
    status: d.status, monogram: d.monogram, fields: d.fields, capabilities: d.capabilities, todayVia: d.todayVia ?? null,
    pushFormats: d.push?.formats ?? [],
  };
}
export type CatalogEntry = ReturnType<typeof catalogEntry>;

/** Validate + normalise a config against the definition's (non-secret) fields. */
export function validateConfig(d: ConnectorDefinition, input: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const f of d.fields) {
    if (f.type === "secret") continue;
    let v = input[f.key] ?? f.default;
    if (v === undefined || v === null || v === "") {
      if (f.required) throw new ConfigError(`${f.label} is required`, f.key);
      continue;
    }
    switch (f.type) {
      case "url": if (typeof v !== "string" || !/^https?:\/\/[^\s]+$/.test(v)) throw new ConfigError(`${f.label} must be an http(s) URL`, f.key); v = v.replace(/\/+$/, ""); break;
      case "number": v = Number(v); if (!Number.isFinite(v)) throw new ConfigError(`${f.label} must be a number`, f.key); break;
      case "boolean": if (typeof v !== "boolean") throw new ConfigError(`${f.label} must be true/false`, f.key); break;
      case "select": if (!f.options?.some((o) => o.value === v)) throw new ConfigError(`${f.label} must be one of ${f.options?.map((o) => o.value).join(", ")}`, f.key); break;
      case "list": v = (Array.isArray(v) ? v : String(v).split(",")).map((x) => String(x).trim()).filter(Boolean); break;
      default: if (typeof v !== "string" || v.length > 2000) throw new ConfigError(`${f.label} must be text`, f.key);
    }
    out[f.key] = v;
  }
  return out;
}

export const secretFields = (d: ConnectorDefinition) => d.fields.filter((f) => f.type === "secret");
export type { PushMeta };
