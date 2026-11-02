/** The Hypothesis Base filter lives in the URL (shareable, back-button friendly). */
export type ReviewFilter = "unreviewed" | "ai_assessed" | "decided" | "open" | "all";
export type SortKey = "severity" | "lastSeen" | "firstSeen" | "title";

export interface HbSearch {
  /** absent = "unreviewed" (the default view: what the engine has not processed yet) */
  review?: ReviewFilter;
  q?: string;
  severities?: string;
  classes?: string;
  tools?: string;
  repos?: string;
  categories?: string;
  cwes?: string;
  hasTrace?: boolean;
  suppressed?: boolean;
  /** absent = "severity" */
  sort?: SortKey;
}

const str = (v: unknown) => (typeof v === "string" && v.trim() ? v.trim().slice(0, 2000) : undefined);
const bool = (v: unknown) => (v === true || v === "true" ? true : v === false || v === "false" ? false : undefined);

export function parseHbSearch(s: Record<string, unknown>): HbSearch {
  const review = (["unreviewed", "ai_assessed", "decided", "open", "all"] as const).find((r) => r === s.review);
  const sort = (["severity", "lastSeen", "firstSeen", "title"] as const).find((r) => r === s.sort);
  return {
    review,
    sort,
    q: str(s.q),
    severities: str(s.severities),
    classes: str(s.classes),
    tools: str(s.tools),
    repos: str(s.repos),
    categories: str(s.categories),
    cwes: str(s.cwes),
    hasTrace: bool(s.hasTrace),
    suppressed: bool(s.suppressed),
  };
}

/** What the API takes (review "all" = no review filter). */
export function toApiQuery(s: HbSearch) {
  const { review = "unreviewed", sort = "severity", hasTrace, suppressed, ...rest } = s;
  return {
    sort,
    ...Object.fromEntries(Object.entries(rest).filter(([, v]) => v !== undefined && v !== "")),
    ...(review === "all" ? {} : { review }),
    ...(hasTrace !== undefined ? { hasTrace: String(hasTrace) } : {}),
    ...(suppressed !== undefined ? { suppressed: String(suppressed) } : {}),
  } as Record<string, string>;
}

export const csvSet = (v?: string) => new Set((v ?? "").split(",").filter(Boolean));
export const toggleCsv = (v: string | undefined, item: string) => {
  const s = csvSet(v);
  if (s.has(item)) s.delete(item);
  else s.add(item);
  return s.size ? [...s].join(",") : undefined;
};
