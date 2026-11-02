/**
 * SCA evidence path (assessment §9). A dependency CVE is not validated by reading the sink the way
 * a SAST finding is, so this gathers different evidence, at the case's resolved revision:
 *
 *   package & version (purl) · CVE / CVSS / CWE / advisory · fixed version (when the tool says)
 *   · direct vs transitive + where IQ found it · every manifest and lockfile of the ecosystem, read
 *   to decide SCANNER VALIDITY (present-runtime / present-dev-only / not-present / unknown) · code
 *   that uses the package (blob search) for the EXPLOITABILITY question.
 *
 * Facts are computed deterministically here; only exploitability is left to a model, and only over
 * the usage code shown. Nothing here turns "no usage found" into "not exploitable".
 */
import type { SourceClient, WindowProvenance, EvidenceProvenance } from "../provenance.ts";
import { sha256 } from "../provenance.ts";
import { numberedWindow } from "../window.ts";
import {
  fixedVersionFrom, MANIFEST_FILES, parsePurl, readManifest, validityOf,
  type ManifestFinding, type PackageRef, type Validity,
} from "./manifests.ts";

export interface ScaFacts {
  purl?: string; package?: PackageRef; cve?: string;
  cvss?: number; cvssVector?: string; cwe?: string[]; summary?: string; references?: string[];
  fixedVersion?: string;
  direct?: boolean; pathnames?: string[];
  manifests: ManifestFinding[];
  validity: Validity; validityWhy: string;
  usage: { path: string; line: number }[]; usageSearched: boolean;
}

const MAX_MANIFESTS = 12, MAX_USAGE_WINDOWS = 4;
const SKIP_DIRS = /(^|\/)(node_modules|vendor|\.git|dist|build|target|\.venv|venv)\//;

export async function gatherSca(o: {
  src?: SourceClient; projectId?: string; ref: string; provenance: EvidenceProvenance; detail: any;
}): Promise<{ facts: ScaFacts; windows: { file: string; fromLine: number; toLine: number; text: string }[] }> {
  const f = o.detail, obs = (f.observations ?? []) as any[];
  const primary = (f.primaryLocation ?? {}) as any;
  const pkg = parsePurl(primary.purl) ?? (primary.packageName && primary.ecosystem
    ? parsePurl(`pkg:${primary.ecosystem}/${primary.packageName}${primary.version ? `@${primary.version}` : ""}`) : undefined);
  const vuln = obs.map((x) => x.vulnerability).find(Boolean) ?? {};
  const dep = obs.map((x) => x.raw?.dependency).find(Boolean) as { directDependency?: boolean } | undefined;
  const facts: ScaFacts = {
    purl: primary.purl, package: pkg, cve: vuln.externalId,
    cvss: vuln.cvssScore ?? undefined, cvssVector: vuln.cvssVector ?? undefined, cwe: vuln.cwe ?? undefined,
    summary: vuln.summary ?? undefined, references: Array.isArray(vuln.references) ? vuln.references.slice(0, 5) : undefined,
    fixedVersion: fixedVersionFrom(obs.map((x) => x.message)),
    direct: typeof dep?.directDependency === "boolean" ? dep.directDependency : undefined,
    pathnames: obs.map((x) => x.raw?.pathnames).find(Array.isArray)?.slice(0, 10),
    manifests: [], validity: "unknown", validityWhy: "", usage: [], usageSearched: false,
  };
  const windows: { file: string; fromLine: number; toLine: number; text: string }[] = [];
  const canRead = !!(o.src && o.projectId && o.provenance.revision.status !== "snippet-only");
  if (!pkg) { facts.validityWhy = "package coordinates not parseable from the finding"; return { facts, windows }; }
  if (!canRead) { facts.validityWhy = "no source access at a resolved revision"; return { facts, windows }; }

  const addWindow = (path: string, content: string, line: number | undefined, fileMeta: { blobId?: string; commitId?: string; contentSha256?: string }) => {
    const w = numberedWindow(content, line, 12);
    windows.push({ file: path, ...w });
    const p: WindowProvenance = {
      file: path, fromLine: w.fromLine, toLine: w.toLine, resolvedSha: fileMeta.commitId ?? o.provenance.revision.resolvedSha,
      blobId: fileMeta.blobId, contentSha256: fileMeta.contentSha256 ?? sha256(content), pathResolution: "exact", snippetMatch: "n/a",
    };
    o.provenance.windows.push(p);
  };

  // 1. scanner validity — manifests + lockfiles of this ecosystem at the revision
  const tree = await o.src!.tree?.(o.projectId!, o.ref).catch(() => null);
  if (!tree) { facts.validityWhy = "repository file list unavailable — cannot locate manifests"; }
  else {
    const rx = MANIFEST_FILES[pkg.ecosystem];
    const paths = tree.filter((p) => !SKIP_DIRS.test(p) && (rx.manifests.test(p) || rx.locks.test(p)))
      .sort((a, b) => a.split("/").length - b.split("/").length).slice(0, MAX_MANIFESTS);
    for (const path of paths) {
      const r = await o.src!.file(o.projectId!, path, o.ref);
      if (r.status !== "ok") { o.provenance.missing.push({ file: path, reason: r.status === "missing" ? "not-found-at-ref" : "fetch-error" }); continue; }
      const mf = readManifest(path, r.content, pkg);
      facts.manifests.push(mf);
      // a declaring file is shown around the declaration; a lockfile that does NOT contain the
      // package is shown from the top so "read in full, absent" is anchored to a delivered window
      if (mf.declared) addWindow(path, r.content, mf.line, r);
      else if (mf.kind === "lock" && mf.parsed) addWindow(path, r.content, undefined, r);
    }
    const v = validityOf(facts.manifests);
    facts.validity = v.validity; facts.validityWhy = v.why;
  }

  // 2. exploitability input — where the package is used (never a verdict by itself)
  if (o.src!.searchBlobs) {
    const term = pkg.ecosystem === "maven" ? (pkg.group ?? pkg.name) : pkg.name;
    const hits = await o.src!.searchBlobs(o.projectId!, term, o.ref).catch(() => null);
    if (hits) {
      facts.usageSearched = true;
      const rx = MANIFEST_FILES[pkg.ecosystem];
      facts.usage = hits.filter((h) => !SKIP_DIRS.test(h.path) && !rx.manifests.test(h.path) && !rx.locks.test(h.path)).slice(0, 10);
      for (const h of facts.usage.slice(0, MAX_USAGE_WINDOWS)) {
        const r = await o.src!.file(o.projectId!, h.path, o.ref);
        if (r.status === "ok") addWindow(h.path, r.content, h.line, r);
      }
    }
  }
  return { facts, windows };
}

export function scaText(facts: ScaFacts, windows: { file: string; fromLine: number; toLine: number; text: string }[], header: string): string {
  const p = facts.package;
  const lines = [
    `Package: ${p ? `${p.group ? `${p.group}:` : ""}${p.name}@${p.version ?? "?"} (${p.ecosystem})` : facts.purl ?? "unknown"}`,
    `Vulnerability: ${facts.cve ?? "?"}  CVSS ${facts.cvss ?? "?"}${facts.cvssVector ? ` (${facts.cvssVector})` : ""}  CWE ${facts.cwe?.join(", ") ?? "n/a"}`,
    `Advisory: ${facts.summary ?? "(no summary)"}${facts.references?.length ? `\nReferences: ${facts.references.join(" ")}` : ""}`,
    `Fixed version: ${facts.fixedVersion ?? "unknown"}`,
    `Dependency: ${facts.direct === true ? "direct" : facts.direct === false ? "transitive" : "direct/transitive unknown"}${facts.pathnames?.length ? `; found by the scanner at ${facts.pathnames.join(", ")}` : ""}`,
    `Scanner validity (computed from manifests/lockfiles): ${facts.validity} — ${facts.validityWhy}`,
    `Manifests read: ${facts.manifests.map((m) => `${m.path}${m.declared ? ` [declared, ${m.scope}${m.versions.length ? `, ${m.versions.join("/")}` : ""}]` : " [not listed]"}`).join("; ") || "none"}`,
    `Usage search: ${facts.usageSearched ? (facts.usage.length ? facts.usage.map((u) => `${u.path}:${u.line}`).join(", ") : "no references found (this does NOT prove the vulnerable code is unreachable)") : "not available"}`,
  ];
  const src = windows.length ? windows.map((w) => `--- ${w.file}:${w.fromLine}-${w.toLine} ---\n${w.text}`).join("\n\n") : "(no source fetched)";
  return `${lines.join("\n")}\n\nSource (${header}):\n${src}`;
}
