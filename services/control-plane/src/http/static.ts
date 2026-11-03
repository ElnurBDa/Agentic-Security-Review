/**
 * Serves the built web app (apps/web/dist): hashed assets with long-lived caching, everything else
 * falls back to index.html (client-side routing). API-ish prefixes are never shadowed.
 */
import { existsSync, statSync } from "node:fs";
import { join, normalize, sep } from "node:path";
import { Elysia } from "elysia";

const RESERVED = /^\/(api|auth|ingest|swagger|health|legacy|ui|findings|queue|summary)(\/|$)/;
export const SPA_CSP = [
  "default-src 'self'", "script-src 'self'", "style-src 'self' 'unsafe-inline'", "img-src 'self' data: blob:", "font-src 'self' data:",
  "connect-src 'self'", "worker-src 'self' blob:", "frame-ancestors 'none'", "base-uri 'self'", "form-action 'self'",
].join("; ");
const SECURITY_HEADERS = { "x-content-type-options": "nosniff", "referrer-policy": "same-origin", "content-security-policy": SPA_CSP, "x-frame-options": "DENY" };

export function staticRoutes(dist: string | null) {
  const app = new Elysia();
  if (!dist || !existsSync(join(dist, "index.html"))) {
    return app.get("/", () => new Response(`<!doctype html><meta charset="utf-8"><title>Agentic Security Review</title><body style="font:16px system-ui;padding:3rem;background:#0f0d0c;color:#f3ebe7"><h1>Agentic Security Review control plane</h1><p>The web app is not built. Run <code>bun run --cwd apps/web build</code>, or use the API at <a style="color:#ff6b5b" href="/swagger">/swagger</a>.</p></body>`, { headers: { "content-type": "text/html; charset=utf-8" } }));
  }
  const index = () => new Response(Bun.file(join(dist, "index.html")), { headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-cache", ...SECURITY_HEADERS } });
  return app
    .get("/", index)
    .get("/*", ({ path, set }) => {
      if (RESERVED.test(path)) { set.status = 404; return { error: "not found" }; }
      const rel = normalize(decodeURIComponent(path)).replace(/^([/\\])+/, "");
      const file = join(dist, rel);
      if (file.startsWith(dist + sep) && existsSync(file) && statSync(file).isFile()) {
        const hashed = rel.startsWith(`assets${sep}`) || rel.startsWith("assets/");
        return new Response(Bun.file(file), { headers: { "cache-control": hashed ? "public, max-age=31536000, immutable" : "no-cache", "x-content-type-options": "nosniff" } });
      }
      return index();
    });
}
