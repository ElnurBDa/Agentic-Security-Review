/**
 * Evidence provenance — WHICH revision of the code the agents actually read, and whether that is
 * the revision the scanner analysed. Pure functions + a small injectable source client, so every
 * case (pinned, inferred, drifted, missing file) is unit-testable without GitLab.
 *
 * Revision resolution, best first:
 *   pinned       scan.commitSha recorded at ingest (CI ?commit=)           — the scanned code
 *   inferred     last commit on the scan's branch at scan time (GitLab API)  — very likely the scanned code
 *   unpinned     branch tip at adjudication time, resolved to a SHA         — may have drifted
 *   snippet-only no GitLab mapping / token                                 — scan-time snippets only
 * Whatever is chosen, every fetch for one case uses the SAME resolved SHA, so windows are mutually
 * consistent even if the branch moves mid-run. Nothing silently switches revision: the status and
 * basis travel with the case and into the verdict.
 */
import { createHash } from "node:crypto";
import { caTls } from "./tls-ca.ts";

export type RevisionStatus = "pinned" | "inferred" | "unpinned" | "snippet-only";
export interface Revision {
  status: RevisionStatus;
  requestedRef: string;          // what we asked for (sha / branch / HEAD)
  resolvedSha?: string;          // the commit the code was actually read at
  basis: string;                 // human-readable why
}

export type SnippetMatch = "exact" | "fuzzy" | "mismatch" | "n/a";
export interface WindowProvenance {
  file: string; fromLine: number; toLine: number;
  resolvedSha?: string; blobId?: string; contentSha256?: string;
  pathResolution: "exact" | "build-root-stripped";
  snippetMatch: SnippetMatch;
  /** Evaluation runs only: how the window was cut ("radius" when absent = production). */
  shape?: string;
}
export interface EvidenceProvenance {
  revision: Revision;
  windows: WindowProvenance[];
  missing: { file: string; reason: "not-found-at-ref" | "fetch-error" | "budget"; detail?: string }[];
  traces: number;                // distinct source→sink traces included
}

export type FileResult =
  | { status: "ok"; content: string; blobId?: string; commitId?: string; contentSha256?: string }
  | { status: "missing" }
  | { status: "error"; detail: string };

/** Source-of-code client (GitLab in production, a fake in tests). */
export interface SourceClient {
  file(projectId: string, path: string, ref: string): Promise<FileResult>;
  /** Newest commit on `branch` at or before `until`; null if none/unavailable. */
  commitAt(projectId: string, branch: string, until: Date): Promise<string | null>;
  /** Current head commit of `branch`; null if unavailable. */
  branchHead(projectId: string, branch: string): Promise<string | null>;
  /** All file paths at `ref` (bounded); optional — SCA manifest discovery. */
  tree?(projectId: string, ref: string): Promise<string[] | null>;
  /** Code search at `ref` (bounded); optional — SCA usage search. */
  searchBlobs?(projectId: string, query: string, ref: string): Promise<{ path: string; line: number }[] | null>;
}

export async function resolveRevision(
  src: SourceClient | undefined,
  projectId: string | undefined,
  o: { scanCommit?: string; branch?: string; defaultBranch?: string; scannedAt?: Date; ingestedAt?: Date },
): Promise<Revision> {
  if (!src || !projectId) {
    return { status: "snippet-only", requestedRef: o.scanCommit ?? o.branch ?? o.defaultBranch ?? "HEAD", basis: "no GitLab mapping/token — scan-time snippets only" };
  }
  if (o.scanCommit) return { status: "pinned", requestedRef: o.scanCommit, resolvedSha: o.scanCommit, basis: "scan.commitSha recorded at ingest" };
  const branch = o.branch ?? o.defaultBranch;
  if (branch) {
    const when = o.scannedAt ?? o.ingestedAt;
    if (when) {
      const sha = await src.commitAt(projectId, branch, when).catch(() => null);
      if (sha) {
        const what = o.scannedAt ? "scan time" : "ingest time (upper bound of scan time)";
        return { status: "inferred", requestedRef: branch, resolvedSha: sha, basis: `last commit on ${branch} at ${what} ${when.toISOString()}` };
      }
    }
    const head = await src.branchHead(projectId, branch).catch(() => null);
    if (head) return { status: "unpinned", requestedRef: branch, resolvedSha: head, basis: `tip of ${branch} at adjudication time — not the scanned revision` };
    return { status: "unpinned", requestedRef: branch, basis: `tip of ${branch} (sha unresolved) — not the scanned revision` };
  }
  return { status: "unpinned", requestedRef: "HEAD", basis: "no branch known — repository HEAD" };
}

const squash = (s: string) => s.replace(/\s+/g, "");
const stripLineNumbers = (windowText: string) => windowText.split("\n").map((l) => l.replace(/^\d+: /, "")).join("\n");

function bigrams(s: string): Map<string, number> {
  const m = new Map<string, number>();
  for (let i = 0; i < s.length - 1; i++) { const b = s.slice(i, i + 2); m.set(b, (m.get(b) ?? 0) + 1); }
  return m;
}
function dice(a: Map<string, number>, b: Map<string, number>, total: number): number {
  let inter = 0;
  for (const [k, n] of a) inter += Math.min(n, b.get(k) ?? 0);
  return total ? (2 * inter) / total : 0;
}
/** Best character-bigram similarity of `needle` against any same-length span of `hay`. */
function bestSpanSimilarity(hay: string, needle: string): number {
  if (hay.length <= needle.length) return dice(bigrams(needle), bigrams(hay), needle.length + hay.length - 2);
  const nb = bigrams(needle), total = 2 * (needle.length - 1);
  let best = 0;
  for (let i = 0; i + needle.length <= hay.length; i++) {
    best = Math.max(best, dice(nb, bigrams(hay.slice(i, i + needle.length)), total));
    if (best === 1) break;
  }
  return best;
}

/** Similarity at or above which a changed snippet counts as "fuzzy" (cosmetic edit) not "mismatch". */
export const FUZZY_SNIPPET_THRESHOLD = 0.9;

/** Does fetched code still contain what the scanner saw? Each scan-time snippet whose node falls in
 *  the window is compared with the window text ignoring whitespace: contained → exact; a span at
 *  ≥ FUZZY_SNIPPET_THRESHOLD bigram similarity → fuzzy (e.g. a comment edit); else mismatch (the
 *  code changed — e.g. a query was parameterized). Only "exact" (or a pinned commit) is trusted. */
export function snippetMatch(windowText: string, snippets: string[]): SnippetMatch {
  const sns = snippets.map(squash).filter((s) => s.length >= 8);
  if (!sns.length) return "n/a";
  const hay = squash(stripLineNumbers(windowText));
  let worst: SnippetMatch = "exact";
  for (const sn of sns) {
    if (hay.includes(sn)) continue;
    if (bestSpanSimilarity(hay, sn) >= FUZZY_SNIPPET_THRESHOLD) worst = "fuzzy";
    else return "mismatch";
  }
  return worst;
}

/** A window can carry a committed verdict only if it is the scanned code (pinned) or demonstrably
 *  identical to what the scanner saw (exact snippet match). */
export const windowTrusted = (rev: Revision, w: Pick<WindowProvenance, "snippetMatch">) =>
  rev.status === "pinned" || w.snippetMatch === "exact";

/** Every citation must fall in a trusted window (decisive evidence must be verifiable). */
export function citationsTrusted(cits: { file: string; line?: number }[], prov: EvidenceProvenance, normalize: (p?: string) => string | undefined): boolean {
  if (!cits.length) return false;
  return cits.every((c) => {
    const f = normalize(c.file);
    const w = prov.windows.find((x) => normalize(x.file) === f && c.line != null && c.line >= x.fromLine && c.line <= x.toLine);
    return !!w && windowTrusted(prov.revision, w);
  });
}

export const sha256 = (s: string) => createHash("sha256").update(s, "utf8").digest("hex");

// ─── GitLab implementation ────────────────────────────────────────────────────

export function gitlabSourceClient(baseUrl: string, token: string): SourceClient {
  const api = `${baseUrl}/api/v4`;
  const tls = caTls(); // include the configured CA explicitly when the runtime needs one
  const get = (path: string) => fetch(`${api}${path}`, { headers: { "PRIVATE-TOKEN": token }, ...(tls ? { tls } : {}) });
  return {
    async file(projectId, path, ref) {
      try {
        const res = await get(`/projects/${projectId}/repository/files/${encodeURIComponent(path)}?ref=${encodeURIComponent(ref)}`);
        if (res.status === 404) return { status: "missing" };
        if (!res.ok) return { status: "error", detail: `HTTP ${res.status}` };
        const j = (await res.json()) as { content?: string; encoding?: string; blob_id?: string; commit_id?: string; content_sha256?: string };
        const content = j.encoding === "base64" ? Buffer.from(j.content ?? "", "base64").toString("utf8") : (j.content ?? "");
        return { status: "ok", content, blobId: j.blob_id, commitId: j.commit_id, contentSha256: j.content_sha256 };
      } catch (e) {
        return { status: "error", detail: e instanceof Error ? e.message : String(e) };
      }
    },
    async commitAt(projectId, branch, until) {
      const res = await get(`/projects/${projectId}/repository/commits?ref_name=${encodeURIComponent(branch)}&until=${encodeURIComponent(until.toISOString())}&per_page=1`);
      if (!res.ok) return null;
      const j = (await res.json()) as { id?: string }[];
      return j[0]?.id ?? null;
    },
    async branchHead(projectId, branch) {
      const res = await get(`/projects/${projectId}/repository/branches/${encodeURIComponent(branch)}`);
      if (!res.ok) return null;
      const j = (await res.json()) as { commit?: { id?: string } };
      return j.commit?.id ?? null;
    },
    async tree(projectId, ref) {
      const out: string[] = [];
      for (let page = 1; page <= 20; page++) { // ≤ 2,000 entries
        const res = await get(`/projects/${projectId}/repository/tree?recursive=true&per_page=100&page=${page}&ref=${encodeURIComponent(ref)}`);
        if (!res.ok) return out.length ? out : null;
        const j = (await res.json()) as { path: string; type: string }[];
        out.push(...j.filter((e) => e.type === "blob").map((e) => e.path));
        if (j.length < 100) break;
      }
      return out;
    },
    async searchBlobs(projectId, query, ref) {
      const res = await get(`/projects/${projectId}/search?scope=blobs&search=${encodeURIComponent(query)}&ref=${encodeURIComponent(ref)}&per_page=20`);
      if (!res.ok) return null;
      const j = (await res.json()) as { path?: string; filename?: string; startline?: number }[];
      return j.map((h) => ({ path: h.path ?? h.filename ?? "", line: h.startline ?? 1 })).filter((h) => h.path);
    },
  };
}
