/**
 * Source evidence for the analyst workspace: the code around a finding, read NOW through the same
 * evidence builder the adjudicator uses (evidence.ts `buildCase`, provenance.ts revision resolution)
 * — no model call. The revision it was read at travels with it: pinned (the scanned commit),
 * inferred, unpinned (branch tip — NOT the scanned code) or snippet-only (nothing fetched), plus the
 * per-window match against the scanner's own snippet and every file that could not be read.
 *
 * Fixture repositories (metadata.fixture) are served ONLY from the in-process demo fixture source;
 * every other repository from GitLab with the service token. Authorization happens before this is
 * called (ingestion src/index.ts).
 */
import { findingDetail } from "@agentic-security-review/ingestion/queries";
import type { SourceEvidence, SourceEvidenceProvider } from "@agentic-security-review/ingestion/workspace";
import { buildCase, defaultSourceClient } from "../evidence.ts";
import type { SourceClient } from "../provenance.ts";
import { fixtureSourceClient } from "./fixture.ts";

const sameSha = (a: string, b: string) => a.startsWith(b) || b.startsWith(a);

type Win = SourceEvidence["windows"][number];
const MATCH_RANK: Record<string, number> = { mismatch: 3, fuzzy: 2, exact: 1, "n/a": 0 };

/** buildCase cuts one window per trace node, so windows of one file overlap — merge overlapping or
 *  adjacent windows (same file, same blob) into one, keeping the WORST snippet match. Window text is
 *  "<n>: line" per line (window.ts), so the union is rebuilt from the numbered lines. */
export function mergeWindows(ws: Win[]): Win[] {
  const out: Win[] = [];
  for (const w of [...ws].sort((a, b) => a.file.localeCompare(b.file) || a.fromLine - b.fromLine)) {
    const last = out[out.length - 1];
    if (last && last.file === w.file && last.blobId === w.blobId && w.fromLine <= last.toLine + 1) {
      const lines = new Map<number, string>();
      for (const t of [last.text, w.text]) for (const l of t.split("\n")) { const m = /^(\d+): /.exec(l); if (m) lines.set(Number(m[1]), l); }
      last.toLine = Math.max(last.toLine, w.toLine);
      last.text = [...lines.entries()].sort((a, b) => a[0] - b[0]).map(([, l]) => l).join("\n");
      if ((MATCH_RANK[w.snippetMatch] ?? 0) > (MATCH_RANK[last.snippetMatch] ?? 0)) last.snippetMatch = w.snippetMatch;
    } else out.push({ ...w });
  }
  return out;
}

export function makeSourceEvidenceProvider(o: { source?: () => SourceClient | undefined; fixtureSource?: SourceClient } = {}): SourceEvidenceProvider {
  const live = o.source ?? defaultSourceClient;
  const fixture = o.fixtureSource ?? fixtureSourceClient();
  return async (findingId) => {
    const detail = await findingDetail(findingId);
    if (!detail) return null;
    const isFixture = (detail.repository?.metadata as Record<string, unknown> | null)?.fixture === true;
    const c = await buildCase(findingId, { source: isFixture ? fixture : live(), loadDetail: async () => detail });
    if (!c) return null;
    const rev = c.provenance.revision;
    const scannedCommit = c.pinnedCommitSha ?? null;
    const windows = mergeWindows(c.windows.map((w) => {
      const p = c.provenance.windows.find((x) => x.file === w.file && x.fromLine === w.fromLine && x.toLine === w.toLine);
      return { file: w.file, fromLine: w.fromLine, toLine: w.toLine, text: w.text ?? "", snippetMatch: p?.snippetMatch ?? "n/a", pathResolution: p?.pathResolution ?? "exact", blobId: p?.blobId };
    }));
    const ev: SourceEvidence = {
      available: windows.length > 0,
      reason: windows.length ? undefined
        : rev.status === "snippet-only" ? `source not fetched: ${rev.basis}`
        : c.provenance.missing.length ? "no file of this finding could be read at the resolved revision" : "the finding has no code location",
      fixture: isFixture,
      revision: { status: rev.status, requestedRef: rev.requestedRef, resolvedSha: rev.resolvedSha, basis: rev.basis },
      scannedCommit,
      sameAsScanned: scannedCommit ? (rev.resolvedSha ? sameSha(rev.resolvedSha, scannedCommit) : false) : null,
      windows,
      missing: c.provenance.missing.map((m) => ({ file: m.file, reason: m.reason, detail: m.detail })),
    };
    return ev;
  };
}
