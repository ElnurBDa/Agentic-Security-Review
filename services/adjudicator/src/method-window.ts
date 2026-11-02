/**
 * Enclosing-method extraction for Java — the evaluation-only "method" evidence window (OWASP
 * Benchmark experiment B). Production evidence stays the ±12-line window; this is only used when an
 * evaluation run injects `windowing: { mode: "method" }` (see evidence.ts BuildDeps).
 *
 * Parser-aware, not regex-on-lines: a lexer skips string/char literals, text blocks and comments, so
 * braces and parentheses inside them never count; braces are matched with a stack; the innermost
 * enclosing block whose header is a method/constructor signature (or an initializer) is the method.
 * Lambdas, control blocks and anonymous-class bodies are looked through to the method that contains
 * them. Anything uncertain returns a reason instead of a guess, and the caller falls back to the
 * production window.
 */

export type MethodWindow =
  | { ok: true; fromLine: number; toLine: number; name: string; kind: "constructor-or-method" | "initializer" }
  | { ok: false; reason: "no-line" | "unbalanced" | "no-enclosing-method" | "too-long"; detail?: string };

const CONTROL = new Set(["if", "for", "while", "switch", "catch", "synchronized", "try", "do", "else", "return", "throw", "new", "assert", "case", "yield"]);
const TYPE_DECL = /(?:^|[\s;{}])(?:class|interface|enum|record|@interface)\s+[A-Za-z_$]/;

interface Block { open: number; close: number; openLine: number; closeLine: number; header: string; headerStart: number }

/** Code with literals and comments neutralized (same length, newlines kept): string/char/text-block
 *  contents become "x" and comments become spaces, so structure can be read without being fooled. */
export function neutralizeJava(src: string): string {
  const out = src.split("");
  const fill = (a: number, b: number, ch: string) => { for (let k = a; k < b; k++) if (out[k] !== "\n" && out[k] !== "\r") out[k] = ch; };
  let i = 0;
  while (i < src.length) {
    const c = src[i], n = src[i + 1];
    if (c === '"' && src.startsWith('"""', i)) { const e = src.indexOf('"""', i + 3); const end = e < 0 ? src.length : e + 3; fill(i + 3, end - 3, "x"); i = end; continue; }
    if (c === '"' || c === "'") {
      let j = i + 1;
      while (j < src.length && src[j] !== c && src[j] !== "\n") j += src[j] === "\\" ? 2 : 1;
      fill(i + 1, Math.min(j, src.length), "x"); i = j + 1; continue;
    }
    if (c === "/" && n === "/") { const e = src.indexOf("\n", i); const end = e < 0 ? src.length : e; fill(i, end, " "); i = end; continue; }
    if (c === "/" && n === "*") { const e = src.indexOf("*/", i + 2); const end = e < 0 ? src.length : e + 2; fill(i, end, " "); i = end; continue; }
    i++;
  }
  return out.join("");
}

function blocks(code: string): Block[] | null {
  const lineAt: number[] = new Array(code.length);
  for (let i = 0, l = 1; i < code.length; i++) { lineAt[i] = l; if (code[i] === "\n") l++; }
  const stack: number[] = [], out: Block[] = [];
  let lastDelim = -1; // last ; { } — the header of a block is the code between it and the {
  const headerOf = new Map<number, { text: string; start: number }>();
  for (let i = 0; i < code.length; i++) {
    const ch = code[i];
    if (ch === "{") {
      const raw = code.slice(lastDelim + 1, i);
      const lead = raw.length - raw.trimStart().length;
      headerOf.set(i, { text: raw.replace(/\s+/g, " ").trim(), start: lastDelim + 1 + lead });
      stack.push(i); lastDelim = i;
    } else if (ch === "}") {
      const open = stack.pop();
      if (open === undefined) return null;
      const h = headerOf.get(open)!;
      out.push({ open, close: i, openLine: lineAt[open]!, closeLine: lineAt[i]!, header: h.text, headerStart: lineAt[Math.min(h.start, code.length - 1)]! });
      lastDelim = i;
    } else if (ch === ";") lastDelim = i;
  }
  return stack.length ? null : out;
}

/** Classify a block header: a method/constructor signature, an initializer, a type body, or other. */
function classify(header: string): { kind: "method"; name: string } | { kind: "initializer" } | { kind: "type" } | { kind: "other" } {
  if (TYPE_DECL.test(` ${header}`)) return { kind: "type" };
  if (header === "" || header === "static") return { kind: "initializer" };
  // strip a trailing throws clause, then require "name(params)" at the end
  const h = header.replace(/\s+throws\s+[\w$.<>?,\s]+$/, "");
  if (!h.endsWith(")")) return { kind: "other" };            // lambda "->", array init "= {", etc.
  let depth = 0, i = h.length - 1;
  for (; i >= 0; i--) { if (h[i] === ")") depth++; else if (h[i] === "(" && --depth === 0) break; }
  if (i < 0) return { kind: "other" };
  const before = h.slice(0, i).trimEnd();
  const m = /([A-Za-z_$][\w$]*)$/.exec(before);
  if (!m) return { kind: "other" };
  const name = m[1]!;
  if (CONTROL.has(name)) return { kind: "other" };
  // what precedes the name decides: `new Foo(..) {` is an anonymous class body; a name after an
  // operator / `return` is an expression. Otherwise it is a declaration: modifiers + return type
  // (method), modifiers only or nothing (constructor).
  const prev = before.slice(0, before.length - name.length).trimEnd();
  if (/(^|[^\w$])new$/.test(prev)) return { kind: "other" };
  if (/(?:[=(,?:!&|+\-*/%^~]|->|(^|[^\w$])return)$/.test(prev)) return { kind: "other" };
  return { kind: "method", name };
}

/** The innermost method/constructor/initializer containing `line`, bounded by `maxLines`. */
export function enclosingJavaMethod(src: string, line: number | undefined, maxLines = 200): MethodWindow {
  if (!line || line < 1) return { ok: false, reason: "no-line" };
  const bs = blocks(neutralizeJava(src));
  if (!bs) return { ok: false, reason: "unbalanced" };
  const containing = bs.filter((b) => b.openLine <= line && line <= b.closeLine).sort((a, b) => b.open - a.open); // innermost first
  for (const b of containing) {
    const c = classify(b.header);
    if (c.kind === "type") return { ok: false, reason: "no-enclosing-method", detail: "sink is in a type body (field initializer?)" };
    if (c.kind === "other") continue;
    const fromLine = Math.min(b.headerStart, b.openLine), toLine = b.closeLine;
    if (toLine - fromLine + 1 > maxLines) return { ok: false, reason: "too-long", detail: `${toLine - fromLine + 1} lines > ${maxLines}` };
    return c.kind === "initializer"
      ? { ok: true, fromLine, toLine, name: "<initializer>", kind: "initializer" }
      : { ok: true, fromLine, toLine, name: c.name, kind: "constructor-or-method" };
  }
  return { ok: false, reason: "no-enclosing-method" };
}
