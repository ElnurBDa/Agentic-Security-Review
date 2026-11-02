import { describe, expect, test } from "bun:test";
import { atOrAboveSeverity, isGraphStrategyKey, severityRank } from "../src/index.ts";

describe("severity", () => {
  test("rank orders critical first, unknown last", () => {
    expect(severityRank("critical")).toBe(0);
    expect(severityRank("info")).toBe(4);
    expect(severityRank("bogus")).toBe(5);
  });
  test("atOrAbove is fail-safe for unknown severities", () => {
    expect(atOrAboveSeverity("high", "medium")).toBe(true);
    expect(atOrAboveSeverity("low", "medium")).toBe(false);
    expect(atOrAboveSeverity(undefined, "critical")).toBe(true);
  });
});
test("graph keys are prefixed", () => {
  expect(isGraphStrategyKey("graph:x")).toBe(true);
  expect(isGraphStrategyKey("c1-tiered")).toBe(false);
});
