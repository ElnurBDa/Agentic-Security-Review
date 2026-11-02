/**
 * Ingest CLI (design rule).
 *
 *   bun run src/cli.ts ssc:dryrun --version 10005 [--no-enrich]   # fetch+normalize, no DB
 *   bun run src/cli.ts ssc:ingest --version 10005 [--no-enrich]   # persist to the Hypothesis Base
 *   bun run src/cli.ts ssc:ingest --all                           # every project version
 *   bun run src/cli.ts stats                                      # summarize the Base
 */
import { FortifySscAdapter, SscClient } from "./adapters/fortify-ssc.ts";
import { FortifyFprAdapter } from "./adapters/fortify-fpr.ts";
import { SonatypeIqAdapter } from "./adapters/sonatype-iq.ts";
import { SarifAdapter } from "./adapters/sarif.ts";
import type { FindingClass } from "./adapters/types.ts";
import { makeArtifactStore } from "./storage/artifact-store.ts";
import { discoverRepositories } from "./discovery/gitlab.ts";
import { persistParsedScan, type IngestStats } from "./pipeline/upsert.ts";
import { withRevision } from "./pipeline/revision.ts";
import { db, schema } from "./db/index.ts";
import { count } from "drizzle-orm";

function sscConfig() {
  if (!process.env.SSC_URL) throw new Error("SSC_URL is not set");
  const token = process.env.SSC_TOKEN;
  if (!token) throw new Error("SSC_TOKEN is not set");
  return {
    baseUrl: process.env.SSC_URL,
    token,
    rejectUnauthorized: (process.env.SSC_TLS_REJECT_UNAUTHORIZED ?? "true") !== "false",
  };
}

function arg(name: string): string | undefined {
  const i = process.argv.indexOf(`--${name}`);
  return i >= 0 ? process.argv[i + 1] : undefined;
}
const flag = (name: string) => process.argv.includes(`--${name}`);

function buildSscAdapter() {
  const version = arg("version");
  return new FortifySscAdapter({
    config: sscConfig(),
    projectVersionIds: flag("all") ? undefined : version ? [Number(version)] : undefined,
    enrichDetails: !flag("no-enrich"),
  });
}

async function sscDryRun() {
  const scans = await buildSscAdapter().parseApi();
  let total = 0, human = 0;
  for (const s of scans) {
    total += s.observations.length;
    human += s.observations.filter((o) => o.humanVerdict).length;
    console.log(`▸ ${s.scan.sourceRef}  class=${s.scan.scanType}  obs=${s.observations.length}`);
  }
  console.log(`= ${scans.length} scan(s), ${total} observation(s), ${human} with human verdicts (dry run) =`);
}

async function sscIngest() {
  const scans = await buildSscAdapter().parseApi();
  const totals: IngestStats = {
    repositoryId: "", scanId: "", findings: 0, observations: 0, codeFlows: 0, verdicts: 0, vulnerabilities: 0,
  };
  for (const s of scans) {
    const st = await persistParsedScan(s);
    totals.findings += st.findings; totals.observations += st.observations;
    totals.codeFlows += st.codeFlows; totals.verdicts += st.verdicts; totals.vulnerabilities += st.vulnerabilities;
    console.log(`▸ ${s.scan.sourceRef}  class=${s.scan.scanType}  obs=${st.observations}  verdicts=${st.verdicts}`);
  }
  console.log(`= persisted: ${totals.findings} finding-rows, ${totals.observations} observations, ` +
    `${totals.verdicts} human verdicts, ${totals.vulnerabilities} vuln links =`);
}

async function fprIngest() {
  const version = arg("version");
  if (!version) throw new Error("--version <pvid> is required");
  const client = new SscClient(sscConfig());
  const pv = (await client.getProjectVersion(Number(version))).data;
  console.log(`downloading FPR for ${pv.project.name} (pvid ${version})…`);
  const bytes = await client.downloadCurrentFpr(Number(version));
  console.log(`FPR ${(bytes.byteLength / 1e6).toFixed(1)} MB; parsing…`);
  const ps = await new FortifyFprAdapter().parseFile(bytes, {
    filename: `ssc-pv-${version}.fpr`, repoName: pv.project.name,
  });
  const withFlows = ps.observations.filter((o) => o.codeFlows?.length).length;
  console.log(`parsed ${ps.observations.length} vulns (${withFlows} with dataflow traces); persisting…`);
  const st = await persistParsedScan(ps, makeArtifactStore());
  console.log(`= persisted: ${st.observations} observations, ${st.codeFlows} code flows, ` +
    `${st.verdicts} human verdicts; raw FPR stored =`);
}

function iqConfig() {
  const username = process.env.IQ_USERNAME, password = process.env.IQ_PASSWORD;
  if (!username || !password) throw new Error("IQ_USERNAME / IQ_PASSWORD not set");
  return { baseUrl: process.env.IQ_URL ?? (() => { throw new Error("IQ_URL is not set"); })(), username, password };
}

async function iqIngest() {
  const app = arg("app");
  const adapter = new SonatypeIqAdapter({
    config: iqConfig(),
    publicIds: flag("all") ? undefined : app ? [app] : undefined,
  });
  const scans = await adapter.parseApi();
  let obs = 0, vulns = 0, verdicts = 0;
  for (const s of scans) {
    const st = await persistParsedScan(s);
    obs += st.observations; vulns += st.vulnerabilities; verdicts += st.verdicts;
    if (st.observations) console.log(`▸ ${s.scan.sourceRef}  cve-findings=${st.observations}`);
  }
  console.log(`= persisted: ${obs} SCA observations, ${vulns} CVE catalog links, ${verdicts} human verdicts =`);
}

async function sarifIngest() {
  const file = arg("file");
  const repo = arg("repo");
  if (!file) throw new Error("--file <path.sarif> is required");
  if (!repo) throw new Error("--repo <pathWithNamespace> is required");
  const bytes = new Uint8Array(await Bun.file(file).arrayBuffer());
  const ps = withRevision(await new SarifAdapter().parseFile(bytes, {
    repoName: repo, filename: file.split("/").pop(),
    findingClass: (arg("class") as FindingClass | undefined),
  }), { commit: arg("commit"), branch: arg("branch") });
  const withFlows = ps.observations.filter((o) => o.codeFlows?.length).length;
  const st = await persistParsedScan(ps, makeArtifactStore());
  console.log(`= persisted: ${st.observations} observations (${withFlows} with flows), ` +
    `${st.codeFlows} code flows from ${ps.scan.toolKey} =`);
}

async function syncAll() {
  // Full sync for a scheduled job (design rule): pull every SSC version + every IQ app, then map repos.
  console.log("== sync:all — SSC (all versions) ==");
  const ssc = new FortifySscAdapter({ config: sscConfig(), enrichDetails: !flag("no-enrich") });
  for (const s of await ssc.parseApi()) { const st = await persistParsedScan(s); if (st.observations) console.log(`  ${s.scan.sourceRef}: ${st.observations}`); }
  console.log("== sync:all — Sonatype IQ (all apps) ==");
  const iq = new SonatypeIqAdapter({ config: iqConfig() });
  for (const s of await iq.parseApi()) { const st = await persistParsedScan(s); if (st.observations) console.log(`  ${s.scan.sourceRef}: ${st.observations}`); }
  console.log("== sync:all — discover GitLab mappings ==");
  await discover();
}

async function discover() {
  const r = await discoverRepositories();
  console.log(`discovered: ${r.matched} matched to GitLab projects`);
  if (r.ambiguous.length) console.log(`  ambiguous (took first): ${r.ambiguous.join(", ")}`);
  if (r.unmatched.length) console.log(`  unmatched: ${r.unmatched.join(", ")}`);
}

async function stats() {
  const [repos] = await db.select({ n: count() }).from(schema.repository);
  const byClassSev = await db
    .select({ cls: schema.finding.findingClass, sev: schema.finding.normalizedSeverity, n: count() })
    .from(schema.finding)
    .groupBy(schema.finding.findingClass, schema.finding.normalizedSeverity);
  const byVerdict = await db
    .select({ outcome: schema.verdict.outcome, by: schema.verdict.decidedBy, n: count() })
    .from(schema.verdict)
    .groupBy(schema.verdict.outcome, schema.verdict.decidedBy);

  console.log(`repositories: ${repos?.n ?? 0}`);
  console.log("findings by class/severity:");
  for (const r of byClassSev) console.log(`  ${r.cls.padEnd(8)} ${r.sev.padEnd(9)} ${r.n}`);
  console.log("verdicts:");
  for (const r of byVerdict) console.log(`  ${r.by.padEnd(16)} ${r.outcome.padEnd(13)} ${r.n}`);
}

const cmd = process.argv[2];
try {
  if (cmd === "ssc:dryrun") await sscDryRun();
  else if (cmd === "ssc:ingest") await sscIngest();
  else if (cmd === "fpr:ingest") await fprIngest();
  else if (cmd === "iq:ingest") await iqIngest();
  else if (cmd === "sarif:ingest") await sarifIngest();
  else if (cmd === "discover") await discover();
  else if (cmd === "sync:all") await syncAll();
  else if (cmd === "stats") await stats();
  else {
    console.log("usage: ssc:dryrun | ssc:ingest [--version|--all] [--no-enrich] | " +
      "fpr:ingest --version <pvid> | iq:ingest [--app <publicId>|--all] | " +
      "sarif:ingest --file <f> --repo <name> [--class sast|secret|iac] [--commit <sha>] [--branch <ref>] | discover | stats");
    process.exit(1);
  }
  process.exit(0);
} catch (e) {
  console.error("error:", e instanceof Error ? e.message : e);
  process.exit(1);
}
