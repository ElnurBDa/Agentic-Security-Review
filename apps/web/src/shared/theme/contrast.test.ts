// @vitest-environment node
/** WCAG contrast of the design tokens, read from the real stylesheet (both themes). */
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, test } from "vitest";

const css = readFileSync(resolve(__dirname, "../../styles/globals.css"), "utf8");
function block(selector: string): Record<string, string> {
  const start = css.indexOf(`${selector} {`);
  const body = css.slice(start, css.indexOf("\n}", start));
  return Object.fromEntries([...body.matchAll(/--([a-z0-9-]+):\s*(#[0-9a-f]{6});/gi)].map((m) => [m[1]!, m[2]!]));
}
const lum = (hex: string) => {
  const c = [1, 3, 5]
    .map((i) => parseInt(hex.slice(i, i + 2), 16) / 255)
    .map((v) => (v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4));
  return 0.2126 * c[0]! + 0.7152 * c[1]! + 0.0722 * c[2]!;
};
const contrast = (a: string, b: string) => {
  const [x, y] = [lum(a), lum(b)].sort((p, q) => q - p);
  return (x! + 0.05) / (y! + 0.05);
};

const TEXT: [string, string][] = [
  ["foreground", "background"],
  ["foreground", "surface"],
  ["foreground", "surface-2"],
  ["muted-foreground", "background"],
  ["muted-foreground", "surface"],
  ["primary-foreground", "primary"],
  ["primary-soft-foreground", "primary-soft"],
  ["link", "background"],
  ["link", "surface"],
  ["danger-foreground", "danger"],
];
const UI: [string, string][] = [
  ["primary", "background"],
  ["primary", "surface"],
  ["subtle-foreground", "surface"],
  ["sev-critical", "surface"],
  ["outcome-fp", "surface"],
  ["outcome-tp", "surface"],
];

describe.each([
  [":root", "light"],
  [".dark", "dark"],
])("%s (%s)", (sel) => {
  const t = block(sel);
  test.each(TEXT)("text %s on %s ≥ 4.5:1 (AA)", (fg, bg) => expect(contrast(t[fg]!, t[bg]!)).toBeGreaterThanOrEqual(4.5));
  test.each(UI)("ui %s on %s ≥ 3:1", (fg, bg) => expect(contrast(t[fg]!, t[bg]!)).toBeGreaterThanOrEqual(3));
});
