/**
 * Upsert pipeline — the shared, tool-agnostic path that turns a ParsedScan into rows in the
 * Hypothesis Base: upsert repository → ensure tool → insert scan → per observation
 * { fingerprint → upsert finding → insert observation → code_flows → vulnerability link →
 *   seed human verdict }.
 *
 * Persistence is idempotent: the same scan re-ingested does not duplicate findings
 * (unique repo+fingerprint), observations (unique scan+toolFindingId), or human verdicts
 * (one current human verdict per finding; a changed label supersedes the old one).
 */
import { and, desc, eq, sql } from "drizzle-orm";
import { db, schema } from "../db/index.ts";
import {
  FINGERPRINT_ALGO_VERSION, purlWithoutVersion,
  sastFingerprint, scaFingerprint, secretFingerprint,
} from "../core/fingerprint.ts";
import type { CanonicalObservation, HumanVerdict, ParsedScan } from "../adapters/types.ts";
import type { ArtifactStore } from "../storage/artifact-store.ts";

const { repository, tool, scan, finding, observation, codeFlow, vulnerability, verdict } = schema;

function first<T>(rows: T[], what: string): T {
  const r = rows[0];
  if (r === undefined) throw new Error(`expected a row from ${what}`);
  return r;
}

function computeFingerprint(repoId: string, o: CanonicalObservation): string {
  switch (o.findingClass) {
    case "sca":
      return scaFingerprint({
        repoId,
        purlNoVersion: purlWithoutVersion(o.fingerprintHints.purl),
        packageName: o.fingerprintHints.packageName,
        vulnerabilityId: o.fingerprintHints.vulnerabilityId,
      });
    case "secret":
      return secretFingerprint({
        repoId, rule: o.fingerprintHints.rule,
        path: o.findingLocation?.file, valueFingerprint: o.fingerprintHints.valueFingerprint,
      });
    case "sast":
    default:
      return sastFingerprint({
        repoId, cwe: o.cwe, category: o.category ?? o.title,
        path: o.findingLocation?.file, sink: o.fingerprintHints.sink,
        toolInstanceId: o.fingerprintHints.toolInstanceId,
      });
  }
}

/**
 * Keep the finding's human verdict in step with the source of record. Same outcome as the current
 * human verdict → no-op (idempotent re-ingest). A CHANGED outcome (e.g. an analyst flips SSC
 * "Not an Issue" → "Exploitable") supersedes the old row and inserts the new one, so history is
 * kept and only one human verdict is current (partial unique index). Returns true when a row was added.
 *
 * An ANALYST decision recorded in this app (actor `user:…`) is never superseded by an import: the
 * scanner's audit state is older information about the same finding. A differing imported label is
 * kept in history as a superseded row (not applied), once per change, so the divergence is visible.
 */
export async function recordHumanVerdict(findingId: string, hv: HumanVerdict, actor?: string): Promise<boolean> {
  const [cur] = await db.select({ id: verdict.id, outcome: verdict.outcome, actor: verdict.actor }).from(verdict)
    .where(and(eq(verdict.findingId, findingId), eq(verdict.decidedBy, "human"), eq(verdict.superseded, false))).limit(1);
  if (cur?.actor?.startsWith("user:")) {
    const [lastImport] = await db.select({ outcome: verdict.outcome, reasoning: verdict.reasoning }).from(verdict)
      .where(and(eq(verdict.findingId, findingId), eq(verdict.decidedBy, "human"), sql`coalesce(${verdict.actor}, 'import:') like 'import:%'`))
      .orderBy(desc(verdict.createdAt)).limit(1);
    if (lastImport?.outcome === hv.outcome && (lastImport.reasoning ?? null) === (hv.reasoning ?? null)) return false;
    await db.insert(verdict).values({
      findingId, outcome: hv.outcome, decidedBy: "human", reasoning: hv.reasoning, actor, superseded: true,
      provenance: { notApplied: "an analyst decision recorded in agentic-security-review is current" },
    });
    return false;
  }
  if (cur?.outcome === hv.outcome) return false;
  if (cur) await db.update(verdict).set({ superseded: true }).where(eq(verdict.id, cur.id));
  const rows = await db.insert(verdict).values({
    findingId, outcome: hv.outcome, decidedBy: "human", reasoning: hv.reasoning, actor,
  }).onConflictDoNothing().returning();
  return !!rows[0];
}

export interface IngestStats {
  repositoryId: string; scanId: string;
  findings: number; observations: number; codeFlows: number; verdicts: number; vulnerabilities: number;
}

export async function persistParsedScan(ps: ParsedScan, store?: ArtifactStore): Promise<IngestStats> {
  const repo = first(await db.insert(repository).values({
    source: ps.repository.source,
    externalId: ps.repository.externalId,
    pathWithNamespace: ps.repository.pathWithNamespace,
    url: ps.repository.url,
    defaultBranch: ps.repository.defaultBranch,
  }).onConflictDoUpdate({
    target: [repository.source, repository.pathWithNamespace],
    set: { updatedAt: new Date() },
  }).returning(), "repository upsert");

  const tl = first(await db.insert(tool).values({
    key: ps.scan.toolKey, displayName: ps.scan.toolKey,
    kind: ps.scan.scanType, adapterKey: ps.scan.adapterKey ?? ps.scan.toolKey,
  }).onConflictDoUpdate({ target: tool.key, set: { enabled: true } }).returning(), "tool upsert");

  let rawArtifactRef: string | undefined;
  if (ps.rawArtifact && store) {
    const key = `${repo.pathWithNamespace}/${ps.scan.toolKey}/${ps.rawArtifact.filename}`;
    rawArtifactRef = await store.put(key, ps.rawArtifact.bytes, "application/zip");
  }

  const sc = first(await db.insert(scan).values({
    repositoryId: repo.id, toolId: tl.id, toolVersion: ps.scan.toolVersion,
    scanType: ps.scan.scanType, commitSha: ps.scan.commitSha, branch: ps.scan.branch,
    ingestionSource: ps.scan.ingestionSource, sourceRef: ps.scan.sourceRef,
    rawArtifactRef, scannedAt: ps.scan.scannedAt, stats: ps.scan.stats ?? {},
  }).returning(), "scan insert");

  const stats: IngestStats = {
    repositoryId: repo.id, scanId: sc.id,
    findings: 0, observations: 0, codeFlows: 0, verdicts: 0, vulnerabilities: 0,
  };

  for (const o of ps.observations) {
    const fp = computeFingerprint(repo.id, o);

    const f = first(await db.insert(finding).values({
      repositoryId: repo.id, fingerprint: fp, fingerprintAlgoVersion: FINGERPRINT_ALGO_VERSION,
      findingClass: o.findingClass, primaryCwe: o.cwe, category: o.category, title: o.title,
      normalizedSeverity: o.normalizedSeverity, primaryLocation: o.findingLocation,
      lifecycleStatus: o.humanVerdict ? "triaged" : "open",
    }).onConflictDoUpdate({
      target: [finding.repositoryId, finding.fingerprint],
      set: { lastSeenAt: new Date() },
    }).returning(), "finding upsert");
    stats.findings++;

    let vulnerabilityId: string | undefined;
    if (o.vulnerability) {
      const v = first(await db.insert(vulnerability).values({
        externalId: o.vulnerability.externalId, cvssVector: o.vulnerability.cvssVector,
        cvssScore: o.vulnerability.cvssScore, summary: o.vulnerability.summary,
        cwe: o.vulnerability.cwe, references: o.vulnerability.references ?? [],
      }).onConflictDoUpdate({
        // always a non-empty set (summary/cvss may be undefined); keep the latest cvss.
        target: vulnerability.externalId,
        set: { externalId: o.vulnerability.externalId, cvssScore: o.vulnerability.cvssScore },
      }).returning(), "vulnerability upsert");
      vulnerabilityId = v.id; stats.vulnerabilities++;
    }

    const obRows = await db.insert(observation).values({
      findingId: f.id, scanId: sc.id, toolId: tl.id,
      toolRuleId: o.toolRuleId, toolFindingId: o.toolFindingId,
      severityRaw: o.severityRaw, confidenceRaw: o.confidenceRaw,
      location: o.location, message: o.message, vulnerabilityId, raw: o.raw, sourceState: o.sourceState,
    }).onConflictDoNothing({ target: [observation.scanId, observation.toolFindingId] }).returning();
    const ob = obRows[0];
    if (!ob) continue; // duplicate observation for this scan
    stats.observations++;

    if (o.codeFlows?.length) {
      await db.insert(codeFlow).values(
        o.codeFlows.map((nodes, i) => ({ observationId: ob.id, ordinal: i, nodes })),
      );
      stats.codeFlows += o.codeFlows.length;
    }

    if (o.humanVerdict && await recordHumanVerdict(f.id, o.humanVerdict, `import:${ps.scan.toolKey}`)) stats.verdicts++;
  }

  return stats;
}
