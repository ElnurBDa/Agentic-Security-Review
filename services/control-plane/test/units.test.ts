/** Pure units: secrets crypto, disposition rails, playbook routing, cron, SSE scoping, CSV. */
import { describe, expect, test } from "bun:test";
import { decrypt, encrypt, keyIdOf } from "../src/secrets/store.ts";
import { DEFAULT_POLICY, evaluatePolicy, type VerdictFacts } from "../src/disposition/policy.ts";
import { DEFAULT_PLAYBOOK, resolveRoute } from "../src/playbooks/resolve.ts";
import { cronMatches, isValidCron } from "../src/connectors/cron.ts";
import { visibleTo } from "../src/events/routes.ts";
import { parseCsv } from "../src/benchmarks/csv.ts";
import { validateConfig, definitionOf } from "../src/connectors/definitions.ts";

describe("secret encryption (AES-256-GCM + AAD)", () => {
  const k = Buffer.alloc(32, 1);
  test("round-trips and never stores plaintext", () => {
    const e = encrypt(k, "c1", "token", "s3cr3t-value");
    expect(e.ciphertext).not.toContain("s3cr3t");
    expect(decrypt(k, "c1", "token", e)).toBe("s3cr3t-value");
    expect(e.keyId).toBe(keyIdOf(k));
  });
  test("a ciphertext cannot be replayed onto another connector / field, or opened with another key", () => {
    const e = encrypt(k, "c1", "token", "v");
    expect(() => decrypt(k, "c2", "token", e)).toThrow();
    expect(() => decrypt(k, "c1", "password", e)).toThrow();
    expect(() => decrypt(Buffer.alloc(32, 2), "c1", "token", e)).toThrow();
  });
  test("IVs are unique per encryption", () => {
    expect(encrypt(k, "c", "f", "same").iv).not.toBe(encrypt(k, "c", "f", "same").iv);
  });
});

describe("disposition rails", () => {
  const f = (o: Partial<VerdictFacts>): VerdictFacts => ({ outcome: "refuted_fp", confidence: 0.95, severity: "low", findingClass: "sast", source: "fortify-ssc", strategy: "c1-tiered", citations: 1, escalateHuman: false, ...o });
  const p = { rules: DEFAULT_POLICY.rules, floor: DEFAULT_POLICY.floor, minConfidence: DEFAULT_POLICY.minConfidence };
  test("a confident low-severity FP may auto-close", () => expect(evaluatePolicy(p, f({})).effective).toBe("auto_close"));
  test("FP at/above the floor needs approval even if a rule says auto", () => {
    const anyAuto = { ...p, rules: [{ id: "all", when: {}, action: "auto_close" as const }] };
    expect(evaluatePolicy(anyAuto, f({ severity: "medium" })).effective).toBe("require_approval");
    expect(evaluatePolicy(anyAuto, f({ severity: "medium" })).rails.map((r) => r.rail)).toContain("floor");
    expect(evaluatePolicy({ ...anyAuto, floor: "critical" }, f({ severity: "critical" })).rails.map((r) => r.rail)).toContain("critical-floor");
  });
  test("a true positive is never written to the source automatically", () => {
    const anyAuto = { ...p, rules: [{ id: "all", when: {}, action: "auto_close" as const }] };
    expect(evaluatePolicy(anyAuto, f({ outcome: "supported_tp" })).effective).toBe("human_review");
    expect(evaluatePolicy(anyAuto, f({ outcome: "supported_tp", escalateHuman: true, severity: "critical" })).rails[0]!.rail).toBe("escalated");
  });
  test("hardening always goes to the backlog; inconclusive / ungrounded / unknown source to a human", () => {
    const anyAuto = { ...p, rules: [{ id: "all", when: {}, action: "auto_close" as const }] };
    expect(evaluatePolicy(anyAuto, f({ outcome: "hardening" })).effective).toBe("hardening_backlog");
    expect(evaluatePolicy(anyAuto, f({ outcome: "inconclusive" })).effective).toBe("human_review");
    expect(evaluatePolicy(anyAuto, f({ citations: 0 })).effective).toBe("human_review");
    expect(evaluatePolicy(anyAuto, f({ source: "unknown" })).effective).toBe("human_review");
  });
  test("low confidence FP → approval", () => {
    const anyAuto = { ...p, rules: [{ id: "all", when: {}, action: "auto_close" as const }] };
    expect(evaluatePolicy(anyAuto, f({ confidence: 0.5 })).rails.map((r) => r.rail)).toContain("min-confidence");
  });
  test("rails never upgrade: a rule asking for human review stays human review", () => {
    expect(evaluatePolicy({ ...p, rules: [{ id: "h", when: {}, action: "human_review" }] }, f({})).effective).toBe("human_review");
  });
});

describe("default policy default playbook", () => {
  test("routes SCA, high-stakes and the rest", () => {
    expect(resolveRoute(DEFAULT_PLAYBOOK, { findingClass: "sca", severity: "critical" }).strategy).toBe("sca-validity");
    expect(resolveRoute(DEFAULT_PLAYBOOK, { findingClass: "sast", severity: "high" }).strategy).toBe("e1-panel");
    expect(resolveRoute(DEFAULT_PLAYBOOK, { findingClass: "secret", severity: "critical" }).strategy).toBe("e1-panel");
    const low = resolveRoute(DEFAULT_PLAYBOOK, { findingClass: "sast", severity: "medium" });
    expect(low).toMatchObject({ strategy: "c1-tiered", model: "gpt-oss-120b", ruleId: null });
  });
  test("repo grants and category substrings match", () => {
    const pb = { rules: [{ id: "r", when: { repos: ["team-a/*"], categories: ["inject"] }, strategy: "d5-evidence-forced" }], fallback: { strategy: "b0-single" } };
    expect(resolveRoute(pb, { findingClass: "sast", severity: "low", category: "SQL Injection", repository: "team-a/svc" }).strategy).toBe("d5-evidence-forced");
    expect(resolveRoute(pb, { findingClass: "sast", severity: "low", category: "SQL Injection", repository: "team-b/svc" }).strategy).toBe("b0-single");
  });
});

describe("cron", () => {
  const at = (iso: string) => new Date(iso);
  test("matches", () => {
    expect(cronMatches("0 2 * * *", at("2026-10-27T02:00:00Z"))).toBe(true);
    expect(cronMatches("0 2 * * *", at("2026-10-27T02:01:00Z"))).toBe(false);
    expect(cronMatches("*/15 * * * *", at("2026-10-27T10:45:00Z"))).toBe(true);
    expect(cronMatches("0 9 * * 1-5", at("2026-10-31T09:00:00Z"))).toBe(false); // Saturday
    expect(cronMatches("0 0 * * 7", at("2026-11-01T00:00:00Z"))).toBe(true);    // Sunday as 7
  });
  test("validates", () => {
    expect(isValidCron("0 2 * * *")).toBe(true);
    expect(isValidCron("every night")).toBe(false);
    expect(isValidCron("0 2 * *")).toBe(false);
  });
});

test("SSE delivery is scoped to the viewer's repositories", () => {
  const e = (repositoryId: string | null) => ({ topic: "job" as const, id: "x", repositoryId, at: "" });
  expect(visibleTo("all", e("r1"))).toBe(true);
  expect(visibleTo(["r1"], e("r1"))).toBe(true);
  expect(visibleTo(["r1"], e("r2"))).toBe(false);
  expect(visibleTo([], e(null))).toBe(true); // repo-less events carry no data (e.g. "connector changed")
});

test("CSV parser handles quotes, commas and newlines", () => {
  expect(parseCsv('a,b\n"x, y","he said ""hi""\nbye"\n')).toEqual([["a", "b"], ["x, y", 'he said "hi"\nbye']]);
});

describe("connector config validation", () => {
  test("required, URL and select fields; secrets never land in config", () => {
    const ssc = definitionOf("fortify-ssc")!;
    expect(() => validateConfig(ssc, { baseUrl: "not a url" })).toThrow(/URL/);
    const c = validateConfig(ssc, { baseUrl: "https://ssc.example/api/v1/", token: "leak?", projectVersionIds: "1, 2" });
    expect(c).toEqual({ baseUrl: "https://ssc.example/api/v1", projectVersionIds: ["1", "2"], fetchTraces: true, enrichDetails: true, tlsVerify: true });
    expect(() => validateConfig(definitionOf("sarif")!, { tool: "nessus" })).toThrow(/one of/);
  });
});
