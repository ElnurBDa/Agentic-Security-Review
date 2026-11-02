/** Browser storage for per-viewer conveniences only (theme, collapsed sidebar). Never throws. */
export function readPref<T>(key: string, fallback: T): T {
  try {
    const v = localStorage.getItem(`asast.${key}`);
    return v === null ? fallback : (JSON.parse(v) as T);
  } catch {
    return fallback;
  }
}
export function writePref(key: string, value: unknown) {
  try {
    localStorage.setItem(`asast.${key}`, typeof value === "string" ? value : JSON.stringify(value));
  } catch {
    /* private mode / blocked */
  }
}
