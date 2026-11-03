/**
 * Human spot-check sheet — the findings a human labelled "Not an Issue" (FP) that ≥1 strategy
 * re-opened as a true positive. A human marks each TP / FP, which gives us the TP ground truth the
 * benchmark is missing (so FP-agreement can become real precision/recall) and tells over-flagging
 * apart from catching an under-triaged issue.
 */
import { findingsMeta, humanVerdictOutcomes, readBatch } from "@agentic-security-review/ingestion/queries";

export async function spotcheckBatch(batchLabel: string): Promise<string> {
  const rows = (await readBatch(batchLabel)) as any[];
  const fids = [...new Set(rows.map((r) => r.findingId as string))];
  const gt = await humanVerdictOutcomes(fids);
  const meta = await findingsMeta(fids);

  const byF = new Map<string, any[]>();
  for (const r of rows) { const a = byF.get(r.findingId) ?? []; a.push(r); byF.set(r.findingId, a); }

  const contested = [...byF.entries()]
    .filter(([fid, rs]) => gt.get(fid) === "refuted_fp" && rs.some((r) => r.outcome === "supported_tp"))
    .sort((a, b) => b[1].filter((r: any) => r.outcome === "supported_tp").length - a[1].filter((r: any) => r.outcome === "supported_tp").length);

  let md = `# Human spot-check — batch "${batchLabel}"\n\n`;
  md += `**${contested.length}** findings that a human triaged as **"Not an Issue" (FP)** but ≥1 strategy re-opened as a **true positive**. `;
  md += `For each: is the model right (a real, exploitable, actionable vuln the human under-triaged) or over-flagging? Mark it — that produces the TP ground truth we lack.\n\n`;
  md += `> How to use: for each finding tick **real TP**, **FP (over-flag)**, or **unsure**. Then we recompute precision/recall against your labels.\n\n---\n\n`;

  for (const [fid, rs] of contested) {
    const m = meta.get(fid);
    const tp = rs.filter((r: any) => r.outcome === "supported_tp");
    const fp = rs.filter((r: any) => r.outcome === "refuted_fp");
    const inc = rs.filter((r: any) => r.outcome === "inconclusive");
    const rep = tp.slice().sort((a: any, b: any) => (b.confidence ?? 0) - (a.confidence ?? 0))[0];
    md += `## ${m?.title ?? fid}\n`;
    md += `**${m?.severity ?? "?"}** · ${m?.category ?? ""} · ${m?.cwe ?? ""} · \`${m?.file ?? "?"}:${m?.line ?? "?"}\`\n\n`;
    md += `Votes: **${tp.length} TP** · ${fp.length} FP · ${inc.length} inconclusive (of ${rs.length}). Flagged TP by: ${tp.map((r: any) => r.strategy).join(", ")}\n\n`;
    md += `> **Model's case** (conf ${rep?.confidence ?? "?"}): ${(rep?.reasoning ?? "").slice(0, 600)}\n`;
    if (rep?.citations?.length) md += `>\n> Cited: ${rep.citations.map((c: any) => `\`${c.file}:${c.line ?? ""}\``).join(", ")}\n`;
    md += `\n**Human verdict:  ☐ real TP   ☐ FP (over-flag)   ☐ unsure**\n\n---\n\n`;
  }
  if (!contested.length) md += `_No contested findings — no strategy re-opened a human-FP as a TP in this batch._\n`;
  return md;
}
