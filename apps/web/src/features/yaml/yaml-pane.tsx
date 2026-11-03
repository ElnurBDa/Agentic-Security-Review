/**
 * YAML view/editor for a config object (a playbook, a strategy graph). Read-only renders the object
 * as highlighted YAML; editable gives a textarea that reports the parsed object back to the caller on
 * every clean parse (the caller owns Save and the server-side validation). Mount it with a `key` that
 * changes when the underlying object should be reloaded (e.g. a different selection, or re-entering
 * the YAML tab), so the text resets from the latest value rather than keeping stale edits.
 */
import { useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import { parse, stringify } from "yaml";
import { Textarea } from "@/shared/ui";
import { CodeView } from "@/shared/ui/code";

export function YamlPane({
  value,
  editable = false,
  onValidChange,
  height = "26rem",
}: {
  value: unknown;
  editable?: boolean;
  onValidChange?: (parsed: unknown) => void;
  height?: string;
}) {
  const { t } = useTranslation();
  const initial = useMemo(() => stringify(value ?? {}), [value]);
  const [text, setText] = useState(initial);
  const [error, setError] = useState<string | null>(null);

  if (!editable) return <CodeView code={initial} file="definition.yaml" maxHeight={height} />;

  const onEdit = (s: string) => {
    setText(s);
    try {
      const parsed = parse(s);
      setError(null);
      onValidChange?.(parsed);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  };

  return (
    <div className="space-y-2">
      <Textarea
        value={text}
        onChange={(e) => onEdit(e.target.value)}
        spellCheck={false}
        className="font-mono text-[12.5px] leading-[1.6]"
        style={{ minHeight: height }}
        aria-label="YAML"
      />
      {error ? (
        <p className="rounded-md border border-danger/30 bg-danger/6 px-2 py-1 font-mono text-xs text-danger">{error}</p>
      ) : (
        <p className="text-xs text-muted-foreground">{t("yaml.hint")}</p>
      )}
    </div>
  );
}
