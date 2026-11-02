/**
 * Source viewer: Shiki (JS regex engine — no WASM, CSP-friendly), lazily loaded with a small set
 * of grammars, rendered as React tokens (no innerHTML). Dual themes via CSS variables. Lines are
 * numbered from the window's real start; highlighted lines get a coral gutter marker.
 */
import { useQuery } from "@tanstack/react-query";
import type { HighlighterCore, ThemedToken } from "shiki/core";
import { cn } from "@/shared/lib/cn";

const LANG_BY_EXT: Record<string, string> = {
  java: "java",
  kt: "kotlin",
  ts: "typescript",
  tsx: "tsx",
  js: "javascript",
  jsx: "jsx",
  mjs: "javascript",
  py: "python",
  cs: "csharp",
  go: "go",
  rb: "ruby",
  php: "php",
  yml: "yaml",
  yaml: "yaml",
  json: "json",
  xml: "xml",
  csproj: "xml",
  tf: "hcl",
  conf: "nginx",
  sql: "sql",
  sh: "bash",
  properties: "ini",
  env: "ini",
};
export const langOf = (file?: string | null) => {
  const f = (file ?? "").toLowerCase();
  if (f.endsWith("dockerfile")) return "dockerfile";
  return LANG_BY_EXT[f.split(".").pop() ?? ""] ?? "text";
};

let hl: Promise<HighlighterCore> | null = null;
function highlighter() {
  hl ??= (async () => {
    const [{ createHighlighterCore }, { createJavaScriptRegexEngine }] = await Promise.all([
      import("shiki/core"),
      import("shiki/engine/javascript"),
    ]);
    return createHighlighterCore({
      themes: [import("shiki/themes/github-light-default.mjs"), import("shiki/themes/github-dark-default.mjs")],
      langs: [
        import("shiki/langs/java.mjs"),
        import("shiki/langs/typescript.mjs"),
        import("shiki/langs/tsx.mjs"),
        import("shiki/langs/javascript.mjs"),
        import("shiki/langs/python.mjs"),
        import("shiki/langs/csharp.mjs"),
        import("shiki/langs/go.mjs"),
        import("shiki/langs/yaml.mjs"),
        import("shiki/langs/json.mjs"),
        import("shiki/langs/xml.mjs"),
        import("shiki/langs/hcl.mjs"),
        import("shiki/langs/nginx.mjs"),
        import("shiki/langs/dockerfile.mjs"),
        import("shiki/langs/sql.mjs"),
        import("shiki/langs/bash.mjs"),
        import("shiki/langs/kotlin.mjs"),
        import("shiki/langs/php.mjs"),
        import("shiki/langs/ini.mjs"),
      ],
      engine: createJavaScriptRegexEngine(),
    });
  })();
  return hl;
}

function useTokens(code: string, lang: string) {
  return useQuery({
    queryKey: ["shiki", lang, code],
    staleTime: Number.POSITIVE_INFINITY,
    queryFn: async (): Promise<ThemedToken[][] | null> => {
      const h = await highlighter();
      if (!h.getLoadedLanguages().includes(lang)) return null;
      return h.codeToTokens(code, {
        lang: lang as never,
        themes: { light: "github-light-default", dark: "github-dark-default" },
        defaultColor: false,
      }).tokens;
    },
  });
}

export function CodeView({
  code,
  file,
  fromLine = 1,
  highlight = [],
  focus,
  className,
  maxHeight = "28rem",
}: {
  code: string;
  file?: string | null;
  fromLine?: number;
  highlight?: number[];
  focus?: number;
  className?: string;
  maxHeight?: string;
}) {
  const lang = langOf(file);
  const { data: tokens } = useTokens(code, lang);
  const lines = code.split("\n");
  const hi = new Set(highlight);
  return (
    <div
      className={cn("shiki overflow-auto rounded-lg border border-border bg-surface-2/50 font-mono text-[12.5px] leading-[1.6]", className)}
      style={{ maxHeight }}
    >
      <table className="w-full border-collapse">
        <tbody>
          {lines.map((l, i) => {
            const n = fromLine + i;
            const on = hi.has(n);
            return (
              <tr
                key={i}
                className={cn(on && "bg-primary-soft", focus === n && "outline outline-1 -outline-offset-1 outline-primary/50")}
                data-line={n}
              >
                <td
                  className={cn(
                    "sticky left-0 w-px select-none border-r border-border bg-surface-2 px-2.5 text-right text-[11px] text-subtle-foreground tabular",
                    on && "border-r-2 border-r-primary text-primary",
                  )}
                >
                  {n}
                </td>
                <td className="px-3 whitespace-pre">
                  {tokens?.[i]
                    ? tokens[i]!.map((tk, j) => (
                        <span key={j} style={tk.htmlStyle as React.CSSProperties}>
                          {tk.content}
                        </span>
                      ))
                    : l || " "}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

/** Pretty JSON for raw records (scanner records are untrusted — rendered as text, never HTML). */
export function JsonView({ value, className }: { value: unknown; className?: string }) {
  const text = typeof value === "string" ? value : JSON.stringify(value, null, 2);
  return <CodeView code={text} file="x.json" className={className} />;
}
