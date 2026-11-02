import type { Strategy } from "../core/types.ts";
import type { Citation } from "../agents/schema.ts";
import { safeParse } from "../agents/schema.ts";
import { normalizeCitations } from "../core/steps.ts";
import * as P from "../agents/prompts.ts";
import { priorityOf } from "../sca/manifests.ts";

type Exploitability = "reachable" | "not-reachable-proven" | "unknown";

/**
 * SCA — dependency CVE adjudication with three facets kept SEPARATE (assessment §9):
 *   scanner validity (computed from manifests/lockfiles at the revision) · exploitability (one model
 *   call over the usage code) · remediation priority (deterministic).
 * Outcome mapping — the presence of a CVE is never proof of exploitability, and the absence of
 * reachability evidence never closes one:
 *   not-present                          → refuted_fp (the scanner is wrong: not in what ships)
 *   present-* + reachable (grounded)     → supported_tp
 *   present-* + not-reachable-proven     → inconclusive (accepted-risk CANDIDATE — a human decides)
 *   present-* / unknown + unknown        → inconclusive (priority still computed and routed)
 */
const sca: Strategy = {
  meta: { key: "sca-validity", title: "SCA validity / exploitability / priority", badge: "core", stance: "neutral", blindFirst: false, decider: "self", multiModel: false, roles: ["classifier"], costStars: 1, caps: { maxCalls: 2 } },
  run: async (ctx) => {
    const s = ctx.case.sca;
    if (!s) return { outcome: "inconclusive", confidence: 0.2, citations: [], reasoning: "not an SCA finding (no dependency facts)", signals: { sca: null } };

    const lockAnchors: Citation[] = s.manifests.filter((m) => m.kind === "lock" && m.parsed && !m.declared)
      .flatMap((m) => { const w = ctx.case.windows.find((x) => x.file === m.path); return w ? [{ file: m.path, line: w.fromLine, note: "lockfile read in full; package absent" }] : []; });

    if (s.validity === "not-present") {
      const facets = { validity: s.validity, exploitability: "unknown" as Exploitability, priority: priorityOf({ cvss: s.cvss, validity: s.validity, exploitability: "unknown" }) };
      return { outcome: "refuted_fp", confidence: 0.9, citations: lockAnchors, reasoning: `Scanner validity: not-present — ${s.validityWhy}`, signals: { sca: { ...facets, why: s.validityWhy, fixedVersion: s.fixedVersion } } };
    }

    let exploitability: Exploitability = "unknown", citations: Citation[] = [], why = "no usage code to assess";
    if (s.usage.length) {
      const raw = await ctx.llm("classifier", { system: P.P_SCA, label: "SCA exploitability", messages: [{ role: "user", content: ctx.case.text }] });
      const p = safeParse<{ exploitability?: string; citations?: unknown; reasoning?: string }>(raw);
      if (p.ok) {
        exploitability = (["reachable", "not-reachable-proven"].includes(p.value.exploitability ?? "") ? p.value.exploitability : "unknown") as Exploitability;
        citations = normalizeCitations(p.value.citations).citations;
        why = p.value.reasoning ?? "";
      } else ctx.note("parse-fail:SCA exploitability", p.error);
    }
    const priority = priorityOf({ cvss: s.cvss, validity: s.validity, exploitability });
    const facets = { validity: s.validity, exploitability, priority, why: s.validityWhy, fixedVersion: s.fixedVersion, direct: s.direct };
    const summary = `validity ${s.validity} (${s.validityWhy}); exploitability ${exploitability}; priority ${priority}${s.fixedVersion ? `; fix ${s.fixedVersion}` : ""}. ${why}`;
    if (exploitability === "reachable" && s.validity !== "unknown") return { outcome: "supported_tp", confidence: 0.8, citations, reasoning: summary, signals: { sca: facets } };
    return { outcome: "inconclusive", confidence: 0.5, citations, reasoning: exploitability === "not-reachable-proven" ? `[accepted-risk candidate — human decision] ${summary}` : summary, signals: { sca: facets } };
  },
};
export default sca;
