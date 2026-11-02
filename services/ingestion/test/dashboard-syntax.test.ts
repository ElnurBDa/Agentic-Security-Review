/**
 * The dashboard has no build step, so nothing else compiles its JavaScript: a syntax error would
 * blank the whole UI while every API test still passes (it happened in 291faa3). Compile — not run —
 * every inline <script> and every served UI module.
 */
import { expect, test } from "bun:test";
import { readdirSync, readFileSync } from "node:fs";

const pub = new URL("../public/", import.meta.url);

test("dashboard inline scripts and UI modules compile", () => {
  const html = readFileSync(new URL("dashboard.html", pub), "utf8");
  const inline = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)].map((m) => m[1]!);
  expect(inline.length).toBeGreaterThan(0);
  const modules = readdirSync(pub).filter((f) => f.endsWith(".js")).map((f) => readFileSync(new URL(f, pub), "utf8"));
  for (const src of [...inline, ...modules]) expect(() => new Function(src)).not.toThrow();
});
