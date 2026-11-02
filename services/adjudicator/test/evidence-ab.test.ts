import { describe, expect, test } from "bun:test";
import { enclosingJavaMethod, neutralizeJava } from "../src/method-window.ts";
import { fetchWindowAt } from "../src/evidence.ts";
import { classifyCell, mcnemarExact, plan } from "../src/benchmark/ab.ts";
import { runExperiment } from "../src/experiment/runner.ts";
import type { SourceClient } from "../src/provenance.ts";

const JAVA = `package p;

import x.Y;

public class BenchmarkTest00001 extends HttpServlet {
    private static final String S = "} not a brace { ";
    private char c = '}';

    @Override
    public void doGet(HttpServletRequest request, HttpServletResponse response)
            throws ServletException, IOException {
        doPost(request, response);
    }

    @Override
    public void doPost(HttpServletRequest request, HttpServletResponse response)
            throws ServletException, IOException {
        String param = request.getParameter("q");
        String bar;
        if (param != null) {
            bar = param.replace("{", "");
        } else {
            bar = "safe";
        }
        Runnable r = () -> {
            String s = """
                text block } with { braces
                """;
        };
        new Thread(new Runnable() {
            public void run() { System.out.println(bar); }
        }).start();
        response.getWriter().println(bar);
    }

    private static class Test {
        public String doSomething(String param) {
            String bar = param;
            return bar;
        }
    }
}
`;
const lineOf = (needle: string, nth = 0) => JAVA.split("\n").map((l, i) => (l.includes(needle) ? i + 1 : 0)).filter(Boolean)[nth]!;

describe("enclosing-method extraction (parser-aware)", () => {
  test("neutralizer keeps length/lines and hides literals", () => {
    const n = neutralizeJava(JAVA);
    expect(n.length).toBe(JAVA.length);
    expect(n.split("\n").length).toBe(JAVA.split("\n").length);
    expect(n).not.toContain("} not a brace {");
  });

  test("sink in doPost → the whole doPost incl. annotation and throws clause, past if/else, lambda, text block", () => {
    const m = enclosingJavaMethod(JAVA, lineOf("response.getWriter().println(bar)"));
    expect(m).toMatchObject({ ok: true, name: "doPost", fromLine: lineOf("@Override", 1), toLine: lineOf("private static class Test") - 2 });
  });

  test("inside if / lambda bodies → still the enclosing method", () => {
    expect(enclosingJavaMethod(JAVA, lineOf('bar = param.replace'))).toMatchObject({ ok: true, name: "doPost" });
    expect(enclosingJavaMethod(JAVA, lineOf("text block"))).toMatchObject({ ok: true, name: "doPost" });
  });

  test("inside an anonymous class method → that method; inside a nested class method → that method", () => {
    expect(enclosingJavaMethod(JAVA, lineOf("public void run()"))).toMatchObject({ ok: true, name: "run" });
    expect(enclosingJavaMethod(JAVA, lineOf("String bar = param;"))).toMatchObject({ ok: true, name: "doSomething" });
  });

  test("safe fallbacks: field initializer, no line, unbalanced, too long", () => {
    expect(enclosingJavaMethod(JAVA, lineOf("private static final String S"))).toMatchObject({ ok: false, reason: "no-enclosing-method" });
    expect(enclosingJavaMethod(JAVA, undefined)).toMatchObject({ ok: false, reason: "no-line" });
    expect(enclosingJavaMethod("class A { void f() { ", 1)).toMatchObject({ ok: false, reason: "unbalanced" });
    expect(enclosingJavaMethod(JAVA, lineOf("response.getWriter().println(bar)"), 10)).toMatchObject({ ok: false, reason: "too-long" });
  });
});

describe("evaluation-only windowing", () => {
  const file = "src/main/java/p/BenchmarkTest00001.java";
  const src: SourceClient = {
    async file(_p, path) { return path === file ? { status: "ok", content: JAVA } : path === "a.py" ? { status: "ok", content: "x = 1\n".repeat(50) } : { status: "missing" }; },
    async commitAt() { return "abc1234"; }, async branchHead() { return "abc1234"; },
  };
  const sink = lineOf("response.getWriter().println(bar)");

  test("PRODUCTION DEFAULT UNCHANGED: no windowing → ±12 lines, no shape recorded", async () => {
    const r = await fetchWindowAt(src, "1", "abc1234", file, sink, []);
    expect(r.ok && r.window.fromLine).toBe(sink - 12);
    expect(r.ok && r.prov.shape).toBeUndefined();
  });

  test("method mode → whole method ∪ the ±12 window (a superset of production), shape recorded", async () => {
    const r = await fetchWindowAt(src, "1", "abc1234", file, sink, [], 12, { mode: "method", maxLines: 200 });
    const m = enclosingJavaMethod(JAVA, sink) as { fromLine: number; toLine: number };
    expect(r.ok && r.prov.shape).toBe("method:doPost+radius");      // the radius reaches past the method end here
    const lastLine = JAVA.split("\n").length; // the radius window is clipped at the end of the file
    expect(r.ok && [r.window.fromLine, r.window.toLine]).toEqual([Math.min(m.fromLine, sink - 12), Math.max(m.toLine, Math.min(sink + 12, lastLine))]);
    expect(r.ok && r.window.text).toContain('String param = request.getParameter("q");');
  });

  test("method mode falls back to ±12 (and says why) for non-Java and over-long methods", async () => {
    const py = await fetchWindowAt(src, "1", "abc1234", "a.py", 25, [], 12, { mode: "method", maxLines: 200 });
    expect(py.ok && py.prov.shape).toBe("radius-fallback:not-java");
    const long = await fetchWindowAt(src, "1", "abc1234", file, sink, [], 12, { mode: "method", maxLines: 5 });
    expect(long.ok && [long.prov.shape, long.window.fromLine]).toEqual(["radius-fallback:too-long", sink - 12]);
  });
});

describe("A/B statistics", () => {
  test("cell classification", () => {
    expect(classifyCell({ findingId: "x", strategy: "s", outcome: "refuted_fp" }, true)).toBe("TP→FP");
    expect(classifyCell({ findingId: "x", strategy: "s", outcome: "inconclusive" }, true)).toBe("TP→inconclusive");
    expect(classifyCell({ findingId: "x", strategy: "s", outcome: "supported_tp" }, false)).toBe("FP→TP");
    expect(classifyCell({ findingId: "x", strategy: "s", outcome: "supported_tp", error: "cap" }, true)).toBe("failed");
    expect(classifyCell(undefined, true)).toBe("not-run");
  });

  test("exact McNemar", () => {
    expect(mcnemarExact(0, 0)).toBe(1);
    expect(mcnemarExact(0, 6)).toBeCloseTo(0.03125, 5);   // 2 × 0.5^6
    expect(mcnemarExact(3, 3)).toBe(1);
  });

  test("plan: B adds the extra packet tokens on every call; caps include the in-flight reserve", () => {
    const p = plan({ strategies: ["b0", "d1"], findings: 10, baselineTokens: { b0: 1000, d1: 5000 }, callsPerCell: { b0: 1, d1: 4 },
      charsA: 30_000, charsB: 60_000, perCellMax: 120_000, concurrency: 3 });
    expect(p.extraPacketTokensPerCallB).toBe(1000);
    expect(p.rows).toEqual([
      { strategy: "b0", cells: 10, estA: 10_000, estB: 20_000, callsPerCell: 1 },
      { strategy: "d1", cells: 10, estA: 50_000, estB: 90_000, callsPerCell: 4 },
    ]);
    expect(p.capA).toBe(Math.ceil((60_000 * 1.5 + 360_000) / 1000) * 1000);
    expect(p.combinedCap).toBe(p.capA + p.capB);
  });
});

describe("spending cap", () => {
  test("a cap below one worst-case cell runs nothing and says so", async () => {
    const logs: string[] = [];
    const r = await runExperiment({ batchLabel: "cap-test", strategies: ["b0-single"], ids: ["00000000-0000-0000-0000-000000000099"], maxTotalTokens: 1000 }, (s) => logs.push(s));
    expect(r.refusedByCap).toBe(1);
    expect(r.tokensSpent).toBe(0);
    expect(logs.some((l) => l.includes("[cap]"))).toBe(true);
  });
});
