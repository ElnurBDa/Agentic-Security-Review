/** A numbered source window: every line prefixed "<n>: " so line-based grounding always works. */
export function numberedWindow(content: string, line?: number, radius = 12): { fromLine: number; toLine: number; text: string } {
  const lines = content.split("\n");
  const from = line && line >= 1 ? Math.max(1, line - radius) : 1;
  const to = line && line >= 1 ? Math.min(lines.length, line + radius) : Math.min(lines.length, radius * 2);
  const text = lines.slice(from - 1, to).map((l, i) => `${from + i}: ${l}`).join("\n");
  return { fromLine: from, toLine: to, text };
}
