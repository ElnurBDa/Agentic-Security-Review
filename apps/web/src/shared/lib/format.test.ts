import { describe, expect, test } from "vitest";
import { describeCron, fmtDuration, fmtPct, fmtRelative, monogramOf, shortSha } from "./format";

describe("format", () => {
  test("durations", () => {
    expect(fmtDuration(450)).toBe("450 ms");
    expect(fmtDuration(9_528)).toBe("9.5 s");
    expect(fmtDuration(76_764)).toBe("1 min 17 s");
    expect(fmtDuration(null)).toBe("—");
  });
  test("percent / sha / relative", () => {
    expect(fmtPct(98)).toBe("98%");
    expect(fmtPct(null)).toBe("—");
    expect(shortSha("de30da7a0000000000")).toBe("de30da7a00");
    expect(fmtRelative(new Date(Date.now() - 3 * 3600_000))).toMatch(/3 hours ago/);
  });
  test("cron in plain language, unknown shapes verbatim", () => {
    expect(describeCron("0 2 * * *")).toBe("Daily at 02:00");
    expect(describeCron("30 6 * * 1")).toBe("Weekly, Mon at 06:30");
    expect(describeCron("*/15 * * * *")).toBe("Every 15 min");
    expect(describeCron("0 */6 * * *")).toBe("Every 6 h");
    expect(describeCron("0 2 1 * *")).toBe("0 2 1 * *");
  });
  test("monograms", () => {
    expect(monogramOf("CodeQL nightly")).toBe("CN");
    expect(monogramOf("gitleaks")).toBe("GI");
    expect(monogramOf("Trivy (containers + IaC)")).toBe("TR");
  });
});
