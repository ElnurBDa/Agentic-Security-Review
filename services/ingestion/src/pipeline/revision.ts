/**
 * Stamp the scanned revision onto a parsed scan. Scanner artifacts (SARIF, FPR) don't reliably
 * carry the commit, but the CI job that produced them knows it ($CI_COMMIT_SHA /
 * $CI_COMMIT_REF_NAME). Phase 1 evidence pins source fetches to `scan.commitSha`; without it,
 * evidence comes from the mutable branch tip. Pure — no I/O.
 */
import type { ParsedScan } from "../adapters/types.ts";

const SHA_RE = /^[0-9a-f]{7,64}$/i; // short or full SHA-1 / SHA-256 object id

/** Throws on a malformed commit (a bad value would silently pin evidence to nothing). */
export function withRevision(ps: ParsedScan, rev: { commit?: string; branch?: string }): ParsedScan {
  const commit = rev.commit?.trim() || undefined;
  if (commit && !SHA_RE.test(commit)) throw new Error(`commit must be a hex git SHA, got "${commit}"`);
  const branch = rev.branch?.trim() || undefined;
  return { ...ps, scan: { ...ps.scan, commitSha: commit ?? ps.scan.commitSha, branch: branch ?? ps.scan.branch } };
}
