/** Severity normalization → the 5-level scale (design rule). Raw tool severity is kept per observation. */

export type NormalizedSeverity = "critical" | "high" | "medium" | "low" | "info";

/** Fortify "friority" (Priority Order): Critical / High / Medium / Low. */
export function fromFortifyFriority(friority?: string | null): NormalizedSeverity {
  switch ((friority ?? "").toLowerCase()) {
    case "critical": return "critical";
    case "high": return "high";
    case "medium": return "medium";
    case "low": return "low";
    default: return "info";
  }
}

/** Fortify FVDL numeric severity (1–5) → normalized scale. */
export function fromFortifySeverityNumber(n?: number | null): NormalizedSeverity {
  if (n == null) return "info";
  if (n >= 4.5) return "critical";
  if (n >= 3.5) return "high";
  if (n >= 2.5) return "medium";
  if (n >= 1.5) return "low";
  return "info";
}

/** CVSS base score (0–10) → normalized scale (CVSS v3.x qualitative bands). */
export function fromCvssScore(score?: number | null): NormalizedSeverity {
  if (score == null) return "info";
  if (score >= 9.0) return "critical";
  if (score >= 7.0) return "high";
  if (score >= 4.0) return "medium";
  if (score > 0.0) return "low";
  return "info";
}

/** Generic string band ("critical"/"high"/…/numeric) for OSS/SARIF tools. */
export function fromGenericSeverity(value?: string | number | null): NormalizedSeverity {
  if (typeof value === "number") return fromCvssScore(value);
  switch ((value ?? "").toString().toLowerCase()) {
    case "critical": case "blocker": return "critical";
    case "high": case "error": return "high";
    case "medium": case "moderate": case "warning": return "medium";
    case "low": case "minor": return "low";
    default: return "info";
  }
}
