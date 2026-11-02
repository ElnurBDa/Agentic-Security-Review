/** Minimal 5-field cron matcher (minute hour day-of-month month day-of-week; *, lists, ranges, steps). UTC. */
function matchField(expr: string, value: number, min: number, max: number): boolean {
  return expr.split(",").some((part) => {
    const [range, stepRaw] = part.split("/");
    const step = stepRaw ? Number(stepRaw) : 1;
    if (!Number.isInteger(step) || step < 1) return false;
    let lo = min, hi = max;
    if (range && range !== "*") {
      const [a, b] = range.split("-").map(Number);
      if (!Number.isInteger(a)) return false;
      lo = a!; hi = b !== undefined && Number.isInteger(b) ? b : stepRaw ? max : a!;
    }
    return value >= lo && value <= hi && (value - lo) % step === 0;
  });
}

export function cronMatches(expr: string, d: Date): boolean {
  const f = expr.trim().split(/\s+/);
  if (f.length !== 5) return false;
  const dow = d.getUTCDay();
  return matchField(f[0]!, d.getUTCMinutes(), 0, 59) && matchField(f[1]!, d.getUTCHours(), 0, 23)
    && matchField(f[2]!, d.getUTCDate(), 1, 31) && matchField(f[3]!, d.getUTCMonth() + 1, 1, 12)
    && (matchField(f[4]!, dow, 0, 7) || (dow === 0 && matchField(f[4]!, 7, 0, 7)));
}

export function isValidCron(expr: string): boolean {
  const f = expr.trim().split(/\s+/);
  return f.length === 5 && f.every((x) => /^(\*|\d+(-\d+)?)(\/\d+)?(,(\*|\d+(-\d+)?)(\/\d+)?)*$/.test(x));
}
