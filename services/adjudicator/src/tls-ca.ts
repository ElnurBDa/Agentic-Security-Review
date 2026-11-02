/** Optional custom CA support: append configured certificates to the system roots. */
import { readFileSync } from "node:fs";
import { rootCertificates } from "node:tls";

let ca: string | undefined;
let loaded = false;

/** The configured CA PEM, or undefined if not configured/readable. Cached after first read. */
export function internalCaPem(): string | undefined {
  if (!loaded) {
    loaded = true;
    const path = process.env.NODE_EXTRA_CA_CERTS || process.env.INTERNAL_CA_PEM;
    if (path) {
      try { ca = readFileSync(path, "utf8"); }
      catch { ca = undefined; }
    }
  }
  return ca;
}

/** Bun/Node fetch `tls` option trusting the system roots plus the configured CA, or undefined when
 *  no custom CA is configured. */
export function caTls(): { ca: string[] } | undefined {
  const pem = internalCaPem();
  return pem ? { ca: [...rootCertificates, pem] } : undefined;
}
