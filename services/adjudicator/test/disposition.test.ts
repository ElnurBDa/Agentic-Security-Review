import { afterEach, describe, expect, test } from "bun:test";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { atOrAboveFloor, executeDisposition, liveWriteRefusal, planDisposition, type FindingProvenance } from "../src/disposition/dispatch.ts";

const fp = (confidence = 0.95) => ({
  findingId: "f1", outcome: "refuted_fp" as const, confidence, escalateHuman: false,
  reasoning: "control present", citations: [{ file: "a.ts", line: 3 }],
});
const ssc = (severity: string): FindingProvenance => ({
  findingId: "f1", title: "t", severity, source: "fortify-ssc", pvid: 10041, issueInstanceId: "ABC", file: "a.ts", line: 3,
});

describe("no auto-close at or above the severity floor", () => {
  test.each(["critical", "high", "medium"])("%s refuted_fp → human review (default floor)", (sev) => {
    const p = planDisposition(fp(), ssc(sev));
    expect(p.route).toBe("human-review");
    expect(p.reason).toContain("no auto-close");
  });
  test.each(["low", "info"])("%s grounded refuted_fp → close-at-source", (sev) => {
    expect(planDisposition(fp(), ssc(sev)).route).toBe("close-at-source");
  });
  test("an explicit floor of critical lets high close", () => {
    expect(planDisposition(fp(), ssc("high"), { noAutoCloseFloor: "critical" }).route).toBe("close-at-source");
  });
  test("unknown severity or a mistyped floor fails safe (protected)", () => {
    expect(atOrAboveFloor(undefined, "medium")).toBe(true);
    expect(atOrAboveFloor("low", "hgih" as any)).toBe(true);
    expect(planDisposition(fp(), ssc("low"), { noAutoCloseFloor: "hgih" as any }).route).toBe("human-review");
  });
});

describe("live write refuses anything not exactly resolved", () => {
  test("placeholders and non-instanceId SSC matches are refused", () => {
    expect(liveWriteRefusal("fortify-ssc", { url: "https://x/projectVersions/1/issues/action", body: { values: { issues: [{ id: "<resolve by file+line: a.ts:3>" }] } } }, undefined))
      .toContain("placeholder");
    expect(liveWriteRefusal("fortify-ssc", { url: "https://x", body: { values: { issues: [{ id: 7 }] } } }, "basename+line")).toContain("instanceId");
    expect(liveWriteRefusal("fortify-ssc", { url: "https://x", body: { values: { issues: [{ id: 7 }] } } }, "instanceId")).toBeUndefined();
    expect(liveWriteRefusal("sonatype-iq", { url: "http://iq/api/v2/policyWaivers/application/<ownerId@app=x>", body: {} })).toContain("placeholder");
  });

  const realFetch = globalThis.fetch;
  afterEach(() => { globalThis.fetch = realFetch; });

  test("--live on an IQ waiver plan sends nothing and records the refusal", async () => {
    let sent = 0;
    globalThis.fetch = (async () => { sent++; return new Response("{}"); }) as unknown as typeof fetch;
    const plan = planDisposition(fp(), { findingId: "f1", title: "t", severity: "low", source: "sonatype-iq", iqApp: "app", purl: "pkg:npm/x@1", cve: "CVE-1" });
    expect(plan.route).toBe("close-at-source");
    const dir = await mkdtemp(join(tmpdir(), "disp-"));
    const rec = await executeDisposition(plan, { dryRun: false, ledgerPath: join(dir, "l.jsonl") });
    expect(rec.status).toStartWith("refused(");
    expect(sent).toBe(0);
  });
});

// A verdict of any outcome (grounded by default).
const v = (outcome: string, confidence = 0.9) => ({
  findingId: "f1", outcome: outcome as any, confidence, escalateHuman: false,
  reasoning: "The control is present and reachable.", citations: [{ file: "a.ts", line: 3 }],
});
const idx = (p: { tagWrite?: { body: unknown } }) => (p.tagWrite!.body as any).values.customTagAudit[0].newCustomTagIndex;
const hasSuppress = (p: { tagWrite?: { body: unknown } }) => "suppressed" in (p.tagWrite!.body as any).values;

describe("policy: every SSC verdict is tagged + commented; only FP suppresses", () => {
  test("supported_tp → human-review + tag Exploitable(4), not suppressed, no close request", () => {
    const p = planDisposition(v("supported_tp"), ssc("low"));
    expect(p.route).toBe("human-review");
    expect(p.request).toBeUndefined();
    expect(idx(p)).toBe(4);
    expect(hasSuppress(p)).toBe(false);
    expect((p.tagWrite!.body as any).values.comment).toContain("supported_tp");
  });
  test("inconclusive → human-review + tag Suspicious(3), not suppressed", () => {
    const p = planDisposition(v("inconclusive"), ssc("low"));
    expect(p.route).toBe("human-review");
    expect(idx(p)).toBe(3);
    expect(hasSuppress(p)).toBe(false);
  });
  test("hardening → backlog + tag Bad Practice(2), not suppressed, no close request", () => {
    const p = planDisposition(v("hardening"), ssc("low"));
    expect(p.route).toBe("hardening-backlog");
    expect(p.request).toBeUndefined();
    expect(idx(p)).toBe(2);
    expect(hasSuppress(p)).toBe(false);
  });
  test("tagging ignores the no-auto-close floor: a high/critical TP is still tagged Exploitable", () => {
    for (const sev of ["high", "critical"]) {
      const p = planDisposition(v("supported_tp"), ssc(sev));
      expect(p.route).toBe("human-review");
      expect(idx(p)).toBe(4);
    }
  });
  test("a protected (≥floor) refuted_fp gets NO SSC write — a human decides severe FPs", () => {
    const p = planDisposition(fp(), ssc("critical"));
    expect(p.route).toBe("human-review");
    expect(p.request).toBeUndefined();
    expect(p.tagWrite).toBeUndefined();
  });
  test("off-SSC TP has no tag write (no Analysis tag concept)", () => {
    const p = planDisposition(v("supported_tp"), { findingId: "f1", title: "t", severity: "low", source: "oss", tool: "semgrep", file: "a.ts", line: 3 });
    expect(p.tagWrite).toBeUndefined();
  });
});

describe("execute: a tag-only write is sent (no suppress), resolved by instanceId", () => {
  const realFetch = globalThis.fetch;
  afterEach(() => { globalThis.fetch = realFetch; });
  test("--live supported_tp POSTs Analysis=Exploitable with the resolved id/revision", async () => {
    const calls: { url: string; method: string; body: any }[] = [];
    globalThis.fetch = (async (url: any, init: any) => {
      calls.push({ url: String(url), method: init?.method ?? "GET", body: init?.body });
      if (String(url).includes("/issues/action")) return new Response("{}", { status: 200 });
      return new Response(JSON.stringify({ data: [{ id: 7, revision: 2, issueInstanceId: "ZZZ", fullFileName: "a.ts", lineNumber: 3 }], count: 1 }), { status: 200 });
    }) as unknown as typeof fetch;
    const prov: FindingProvenance = { findingId: "f1", title: "t", severity: "high", source: "fortify-ssc", pvid: 99901, issueInstanceId: "ZZZ", file: "a.ts", line: 3 };
    const plan = planDisposition(v("supported_tp"), prov, { sscBase: "https://ssc.test/api/v1" });
    const dir = await mkdtemp(join(tmpdir(), "disp-"));
    const rec = await executeDisposition(plan, { dryRun: false, sscToken: "t", ledgerPath: join(dir, "l.jsonl") });
    expect(rec.status).toBe("LIVE 200 (tag-only)");
    const action = calls.find((c) => c.url.includes("/issues/action"))!;
    expect(action.method).toBe("POST");
    const body = JSON.parse(action.body);
    expect(body.values.customTagAudit[0].newCustomTagIndex).toBe(4);
    expect("suppressed" in body.values).toBe(false);
    expect(body.values.issues[0]).toEqual({ id: 7, revision: 2 });
  });
});
