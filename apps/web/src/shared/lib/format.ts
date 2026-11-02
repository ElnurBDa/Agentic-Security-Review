/** Locale-aware formatting helpers (one place, so a future locale switch changes them all). */
const nf = new Intl.NumberFormat(undefined);
const compact = new Intl.NumberFormat(undefined, { notation: "compact", maximumFractionDigits: 1 });
const rtf = new Intl.RelativeTimeFormat(undefined, { numeric: "auto" });
const dtf = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" });

export const fmtNumber = (n: number | null | undefined) => (n == null || Number.isNaN(n) ? "—" : nf.format(n));
export const fmtCompact = (n: number | null | undefined) => (n == null || Number.isNaN(n) ? "—" : compact.format(n));
export const fmtPct = (n: number | null | undefined, digits = 0) => (n == null || Number.isNaN(n) ? "—" : `${n.toFixed(digits)}%`);
export const fmtDate = (d: string | Date | null | undefined) => (d ? dtf.format(new Date(d)) : "—");

export function fmtDuration(ms: number | null | undefined): string {
  if (ms == null || Number.isNaN(ms)) return "—";
  if (ms < 1000) return `${Math.round(ms)} ms`;
  const s = ms / 1000;
  if (s < 60) return `${s < 10 ? s.toFixed(1) : Math.round(s)} s`;
  const m = Math.floor(s / 60),
    rs = Math.round(s % 60);
  if (m < 60) return rs ? `${m} min ${rs} s` : `${m} min`;
  const h = Math.floor(m / 60),
    rm = m % 60;
  return rm ? `${h} h ${rm} min` : `${h} h`;
}

export function fmtRelative(d: string | Date | null | undefined, now = Date.now()): string {
  if (!d) return "—";
  const diff = (new Date(d).getTime() - now) / 1000;
  const abs = Math.abs(diff);
  const [v, unit]: [number, Intl.RelativeTimeFormatUnit] =
    abs < 45
      ? [diff, "second"]
      : abs < 2700
        ? [diff / 60, "minute"]
        : abs < 79200
          ? [diff / 3600, "hour"]
          : abs < 2592000
            ? [diff / 86400, "day"]
            : [diff / 2592000, "month"];
  return rtf.format(Math.round(v), unit);
}

export const shortId = (id: string | null | undefined) => (id ? id.slice(0, 8) : "—");
export const shortSha = (sha: string | null | undefined) => (sha ? sha.slice(0, 10) : "—");

const DOW = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
/** Plain-language form of the common 5-field cron shapes; anything else is returned as written. */
export function describeCron(expr: string): string {
  const f = expr.trim().split(/\s+/);
  if (f.length !== 5) return expr;
  const [m, h, dom, mon, dow] = f as [string, string, string, string, string];
  const num = (v: string) => /^\d+$/.test(v);
  const at = () => `${h.padStart(2, "0")}:${m.padStart(2, "0")}`;
  if (dom === "*" && mon === "*") {
    if (num(m) && num(h) && dow === "*") return `Daily at ${at()}`;
    if (num(m) && num(h) && num(dow) && Number(dow) <= 6) return `Weekly, ${DOW[Number(dow)]} at ${at()}`;
    if (num(m) && num(h) && dow === "1-5") return `Weekdays at ${at()}`;
    if (/^\*\/\d+$/.test(m) && h === "*" && dow === "*") return `Every ${m.slice(2)} min`;
    if (num(m) && /^\*\/\d+$/.test(h) && dow === "*") return `Every ${h.slice(2)} h`;
    if (num(m) && h === "*" && dow === "*") return "Hourly";
  }
  return expr;
}

/** Two-letter monogram from a free-form name ("CodeQL nightly" → "CN", "gitleaks" → "GI"). */
export function monogramOf(name: string): string {
  const words = name
    .replace(/\(.*?\)/g, "")
    .split(/[^A-Za-z0-9]+/)
    .filter(Boolean);
  const s = words.length >= 2 ? words[0]![0]! + words[1]![0]! : (words[0] ?? "?").slice(0, 2);
  return s.toUpperCase();
}
