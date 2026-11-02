/**
 * Dependency-manifest reading for SCA adjudication (assessment §9). Pure, heuristic, conservative:
 * every function answers "what does THIS file say about the package", and anything it can't parse
 * is reported as unknown — never as "absent". Only a LOCKFILE (the full resolved tree, transitive
 * deps included) can show a package is not shipped; a manifest lists direct deps only.
 */

export type Ecosystem = "npm" | "maven" | "pypi" | "golang" | "nuget";
export type Scope = "runtime" | "dev" | "test" | "provided" | "optional" | "unknown";

export interface PackageRef { ecosystem: Ecosystem; name: string; group?: string; version?: string }

/** pkg:npm/%40scope/name@1.2.3 · pkg:maven/org.x/art@1 · pkg:pypi/requests@2 · pkg:golang/github.com/a/b@v1 · pkg:nuget/Pkg@1 */
export function parsePurl(purl?: string): PackageRef | undefined {
  const m = /^pkg:([^/]+)\/(.+?)(?:@([^?#]+))?(?:[?#].*)?$/.exec(purl ?? "");
  if (!m) return undefined;
  const type = m[1]!.toLowerCase(), path = decodeURIComponent(m[2]!), version = m[3] ? decodeURIComponent(m[3]) : undefined;
  const eco = ({ npm: "npm", maven: "maven", pypi: "pypi", golang: "golang", nuget: "nuget" } as Record<string, Ecosystem>)[type];
  if (!eco) return undefined;
  if (eco === "maven") { const [group, name] = path.split("/"); return name ? { ecosystem: eco, group, name, version } : undefined; }
  return { ecosystem: eco, name: path, version };
}

export const MANIFEST_FILES: Record<Ecosystem, { manifests: RegExp; locks: RegExp }> = {
  npm: { manifests: /(^|\/)package\.json$/, locks: /(^|\/)(package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml)$/ },
  maven: { manifests: /(^|\/)pom\.xml$/, locks: /(^|\/)(gradle\.lockfile)$/ },
  pypi: { manifests: /(^|\/)(requirements[^/]*\.txt|pyproject\.toml|setup\.py|Pipfile)$/, locks: /(^|\/)(poetry\.lock|Pipfile\.lock|uv\.lock)$/ },
  golang: { manifests: /(^|\/)go\.mod$/, locks: /(^|\/)go\.sum$/ },
  nuget: { manifests: /\.(cs|vb|fs)proj$/, locks: /(^|\/)packages\.lock\.json$/ },
};

export interface ManifestFinding {
  path: string; kind: "manifest" | "lock";
  declared: boolean;               // the package appears in this file
  scope: Scope;
  versions: string[];              // versions this file pins/resolves (may be ranges for manifests)
  line?: number;                   // first line mentioning it (for an evidence window)
  parsed: boolean;                 // false → could not read this file → it proves nothing
}

const pyNorm = (s: string) => s.toLowerCase().replace(/[-_.]+/g, "-");
const lineOf = (content: string, needle: string | RegExp) => {
  const lines = content.split("\n");
  const i = lines.findIndex((l) => (typeof needle === "string" ? l.includes(needle) : needle.test(l)));
  return i >= 0 ? i + 1 : undefined;
};
const esc = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

export function readManifest(path: string, content: string, pkg: PackageRef): ManifestFinding {
  const kind: ManifestFinding["kind"] = MANIFEST_FILES[pkg.ecosystem].locks.test(path) ? "lock" : "manifest";
  const none = (parsed = true): ManifestFinding => ({ path, kind, declared: false, scope: "unknown", versions: [], parsed });
  const base = path.split("/").pop()!;
  try {
    switch (pkg.ecosystem) {
      case "npm": {
        if (base === "package.json") {
          const j = JSON.parse(content);
          const sections: [string, Scope][] = [["dependencies", "runtime"], ["optionalDependencies", "optional"], ["peerDependencies", "runtime"], ["devDependencies", "dev"]];
          for (const [sec, scope] of sections) {
            const v = j?.[sec]?.[pkg.name];
            if (v != null) return { path, kind, declared: true, scope, versions: [String(v)], line: lineOf(content, `"${pkg.name}"`), parsed: true };
          }
          return none();
        }
        if (base === "package-lock.json" || base === "npm-shrinkwrap.json") {
          const j = JSON.parse(content);
          const hits = Object.entries<any>(j?.packages ?? {}).filter(([k]) => k === `node_modules/${pkg.name}` || k.endsWith(`/node_modules/${pkg.name}`));
          if (!hits.length && j?.dependencies?.[pkg.name]) hits.push([pkg.name, j.dependencies[pkg.name]]);
          if (!hits.length) return none();
          const allDev = hits.every(([, v]) => v?.dev === true);
          return { path, kind, declared: true, scope: allDev ? "dev" : "runtime", versions: [...new Set(hits.map(([, v]) => String(v?.version)))], line: lineOf(content, `node_modules/${pkg.name}"`), parsed: true };
        }
        // yarn.lock / pnpm-lock.yaml: presence + versions only (no reliable dev marker)
        const re = new RegExp(`(^|\\n)\\s*["'/]?${esc(pkg.name)}@`, "m");
        if (!re.test(content) && !content.includes(`/${pkg.name}/`)) return none();
        const versions = [...content.matchAll(new RegExp(`${esc(pkg.name)}@[^\\n]*\\n\\s+version:?\\s+"?([^"\\s]+)`, "g"))].map((m) => m[1]!);
        return { path, kind, declared: true, scope: "unknown", versions: [...new Set(versions)], line: lineOf(content, `${pkg.name}@`), parsed: true };
      }
      case "maven": {
        const blocks = [...content.matchAll(/<dependency>([\s\S]*?)<\/dependency>/g)].map((m) => m[1]!);
        const b = blocks.find((x) => new RegExp(`<artifactId>\\s*${esc(pkg.name)}\\s*</artifactId>`).test(x) && (!pkg.group || x.includes(pkg.group)));
        if (!b) return none();
        const scope = (/<scope>\s*(\w+)\s*<\/scope>/.exec(b)?.[1] ?? "compile").toLowerCase();
        const v = /<version>\s*([^<\s]+)\s*<\/version>/.exec(b)?.[1];
        return { path, kind, declared: true, scope: scope === "test" ? "test" : scope === "provided" ? "provided" : "runtime", versions: v ? [v] : [], line: lineOf(content, `<artifactId>${pkg.name}</artifactId>`), parsed: true };
      }
      case "pypi": {
        const want = pyNorm(pkg.name);
        if (base === "poetry.lock" || base === "uv.lock") {
          for (const blk of content.split(/\n(?=\[\[package\]\])/)) {
            const name = /name\s*=\s*"([^"]+)"/.exec(blk)?.[1];
            if (name && pyNorm(name) === want) {
              const cat = /category\s*=\s*"(\w+)"/.exec(blk)?.[1];
              return { path, kind, declared: true, scope: cat === "dev" ? "dev" : cat === "main" ? "runtime" : "unknown", versions: [/version\s*=\s*"([^"]+)"/.exec(blk)?.[1] ?? ""].filter(Boolean), line: lineOf(content, `"${name}"`), parsed: true };
            }
          }
          return none();
        }
        if (base === "Pipfile.lock") {
          const j = JSON.parse(content);
          for (const [sec, scope] of [["default", "runtime"], ["develop", "dev"]] as const) {
            const hit = Object.entries<any>(j?.[sec] ?? {}).find(([k]) => pyNorm(k) === want);
            if (hit) return { path, kind, declared: true, scope, versions: [String(hit[1]?.version ?? "").replace(/^==/, "")], line: lineOf(content, `"${hit[0]}"`), parsed: true };
          }
          return none();
        }
        const devFile = /dev|test/i.test(base);
        const ln = content.split("\n").findIndex((l) => pyNorm(l.trim().split(/[\s=<>!~;[]/)[0] ?? "") === want || new RegExp(`["']${esc(pkg.name)}[\\s=<>!~\\]"']`, "i").test(l));
        if (ln < 0) return none();
        const v = /[=~<>!]=\s*([\w.]+)/.exec(content.split("\n")[ln]!)?.[1];
        return { path, kind, declared: true, scope: devFile ? "dev" : "unknown", versions: v ? [v] : [], line: ln + 1, parsed: true };
      }
      case "golang": {
        const re = new RegExp(`^\\s*(?:require\\s+)?${esc(pkg.name)}\\s+(v[^\\s]+)(.*)$`, "m");
        const m = re.exec(content);
        if (!m) return none();
        // Go has no dev scope in go.mod (test-only deps are not distinguishable here) → runtime
        return { path, kind, declared: true, scope: "runtime", versions: [m[1]!], line: lineOf(content, re), parsed: true };
      }
      case "nuget": {
        if (base === "packages.lock.json") {
          const j = JSON.parse(content);
          for (const fw of Object.values<any>(j?.dependencies ?? {})) {
            const hit = Object.entries<any>(fw ?? {}).find(([k]) => k.toLowerCase() === pkg.name.toLowerCase());
            if (hit) return { path, kind, declared: true, scope: "runtime", versions: [String(hit[1]?.resolved ?? "")], line: lineOf(content, `"${hit[0]}"`), parsed: true };
          }
          return none();
        }
        const re = new RegExp(`<PackageReference\\b[^>]*\\bInclude="${esc(pkg.name)}"[^>]*>`, "i");
        const m = re.exec(content);
        if (!m) return none();
        const version = /\bVersion="([^"]+)"/i.exec(m[0])?.[1];
        const privateAssets = /PrivateAssets="all"/i.test(m[0]);
        return { path, kind, declared: true, scope: privateAssets ? "dev" : "runtime", versions: version ? [version] : [], line: lineOf(content, re), parsed: true };
      }
    }
  } catch {
    return none(false);
  }
}

export type Validity = "present-runtime" | "present-dev-only" | "not-present" | "unknown";

/** Combine per-file readings into scanner validity. "not-present" ONLY when a lockfile of this
 *  ecosystem was read successfully and none (lock or manifest) mentions the package. */
export function validityOf(findings: ManifestFinding[]): { validity: Validity; why: string } {
  const read = findings.filter((f) => f.parsed);
  const hits = read.filter((f) => f.declared);
  if (hits.some((h) => ["runtime", "optional", "provided"].includes(h.scope))) return { validity: "present-runtime", why: `declared for runtime in ${hits.filter((h) => ["runtime", "optional", "provided"].includes(h.scope)).map((h) => h.path).join(", ")}` };
  if (hits.length && hits.every((h) => h.scope === "dev" || h.scope === "test")) return { validity: "present-dev-only", why: `only dev/test scope in ${hits.map((h) => h.path).join(", ")}` };
  if (hits.length) return { validity: "unknown", why: `present in ${hits.map((h) => h.path).join(", ")} but scope not determinable` };
  const locks = read.filter((f) => f.kind === "lock");
  if (locks.length) return { validity: "not-present", why: `absent from lockfile(s) ${locks.map((l) => l.path).join(", ")} and every manifest read` };
  return { validity: "unknown", why: read.length ? "not in any manifest, and no lockfile to rule out a transitive dependency" : "no dependency manifest found at this revision" };
}

export type Priority = "P1" | "P2" | "P3" | "P4" | "n/a";

/** Remediation priority — deterministic, separate from validity and exploitability. */
export function priorityOf(o: { cvss?: number | null; validity: Validity; exploitability: "reachable" | "not-reachable-proven" | "unknown" }): Priority {
  if (o.validity === "not-present") return "n/a";
  const s = o.cvss ?? 5;
  let p = s >= 9 ? 1 : s >= 7 ? 2 : s >= 4 ? 3 : 4;
  if (o.validity === "present-dev-only") p += 1;
  if (o.exploitability === "reachable") p -= 1;
  if (o.exploitability === "not-reachable-proven") p += 1;
  return `P${Math.min(4, Math.max(1, p))}` as Priority;
}

/** "Fixed Version: 1.2.4" (Trivy SARIF message) or similar advisory text → fixed version. */
export function fixedVersionFrom(texts: (string | null | undefined)[]): string | undefined {
  for (const t of texts) { const m = /fixed\s*(?:in\s*)?version[s]?\s*[:=]\s*([^\s,;]+)/i.exec(t ?? ""); if (m) return m[1]; }
  return undefined;
}
