import { describe, expect, test } from "vitest";
import { parseHbSearch, toApiQuery, toggleCsv } from "./search";

describe("Hypothesis Base URL state", () => {
  test("defaults stay out of the URL but reach the API", () => {
    const s = parseHbSearch({});
    expect(s.review).toBeUndefined();
    expect(toApiQuery(s)).toEqual({ sort: "severity", review: "unreviewed" });
  });
  test("unknown values are dropped; booleans parse", () => {
    const s = parseHbSearch({ review: "bogus", sort: "nope", hasTrace: "true", q: "  sqli ", severities: "high,critical" });
    expect(s).toMatchObject({ review: undefined, sort: undefined, hasTrace: true, q: "sqli", severities: "high,critical" });
    expect(toApiQuery({ ...s, review: "all" })).toEqual({ sort: "severity", q: "sqli", severities: "high,critical", hasTrace: "true" });
  });
  test("toggleCsv adds, removes and clears", () => {
    expect(toggleCsv(undefined, "a")).toBe("a");
    expect(toggleCsv("a,b", "a")).toBe("b");
    expect(toggleCsv("a", "a")).toBeUndefined();
  });
});
