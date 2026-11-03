/** Parameter inspector rendered generically from the node catalog's descriptors (a new param = no UI code). */
import { AGENT_OUTCOMES, SEVERITIES } from "@agentic-security-review/domain";
import { BUILTIN_STRATEGIES, type GraphNode, NODE_KINDS_CATALOG, type ParamDescriptor } from "@agentic-security-review/strategy-graph";
import { useTranslation } from "react-i18next";
import { cn } from "@/shared/lib/cn";
import { Checkbox, FieldHint, Input, Label, Select, Switch } from "@/shared/ui";

function ParamField({
  d,
  value,
  onChange,
  disabled,
}: {
  d: ParamDescriptor;
  value: unknown;
  onChange(v: unknown): void;
  disabled?: boolean;
}) {
  const { t } = useTranslation();
  const inherited = d.inherit && (value === null || value === undefined);
  const id = `p-${d.key}`;
  const control = (() => {
    switch (d.type) {
      case "int":
      case "number":
        return (
          <Input
            id={id}
            type="number"
            disabled={disabled || inherited}
            min={d.min}
            max={d.max}
            step={d.step ?? (d.type === "int" ? 1 : 0.05)}
            value={inherited ? "" : String(value ?? d.defaultValue ?? "")}
            placeholder={inherited ? String(d.defaultValue ?? "") : undefined}
            onChange={(e) => onChange(e.target.value === "" ? (d.inherit ? null : undefined) : Number(e.target.value))}
          />
        );
      case "bool":
        return <Switch id={id} disabled={disabled} checked={value === true} onCheckedChange={onChange} />;
      case "text":
        return (
          <Input
            id={id}
            disabled={disabled}
            value={String(value ?? "")}
            placeholder={String(d.defaultValue ?? "")}
            onChange={(e) => onChange(e.target.value || undefined)}
            maxLength={80}
          />
        );
      case "enum":
        return (
          <Select
            disabled={disabled}
            value={String(value ?? d.defaultValue)}
            onValueChange={onChange}
            options={(d.options ?? []).map((o) => ({ value: o.value, label: o.label }))}
          />
        );
      case "severity":
        return (
          <Select
            disabled={disabled}
            value={String(value ?? "none")}
            onValueChange={(v) => onChange(v === "none" ? null : v)}
            options={[{ value: "none", label: "—" }, ...SEVERITIES.map((s) => ({ value: s, label: s }))]}
          />
        );
      case "strategy":
        return (
          <Select
            disabled={disabled}
            value={String(value ?? d.defaultValue)}
            onValueChange={onChange}
            options={BUILTIN_STRATEGIES.map((b) => ({ value: b.key, label: b.key, hint: b.title }))}
          />
        );
      case "outcomes": {
        const sel = new Set((value as string[] | undefined) ?? (d.defaultValue as string[]));
        return (
          <div className="flex flex-wrap gap-2">
            {AGENT_OUTCOMES.map((o) => (
              <label key={o} className="flex items-center gap-1.5 text-xs">
                <Checkbox
                  disabled={disabled}
                  checked={sel.has(o)}
                  onCheckedChange={(on) => {
                    const n = new Set(sel);
                    if (on) n.add(o);
                    else n.delete(o);
                    onChange([...n]);
                  }}
                />
                {t(`enum.outcome.${o}`)}
              </label>
            ))}
          </div>
        );
      }
    }
  })();
  return (
    <div className="space-y-1.5">
      <div className="flex items-center justify-between gap-2">
        <Label htmlFor={id}>{d.label}</Label>
        {d.inherit ? (
          <label className="flex items-center gap-1.5 text-[11px] text-muted-foreground">
            <Checkbox disabled={disabled} checked={!!inherited} onCheckedChange={(on) => onChange(on ? null : (d.defaultValue ?? 1))} />
            {t("studio.inherit")}
          </label>
        ) : null}
      </div>
      {control}
      {d.help ? <FieldHint>{d.help}</FieldHint> : null}
    </div>
  );
}

export function Inspector({ node, onChange, readOnly }: { node: GraphNode | null; onChange(n: GraphNode): void; readOnly?: boolean }) {
  const { t } = useTranslation();
  if (!node) return <p className="text-sm text-muted-foreground">{t("studio.selectNode")}</p>;
  const desc = NODE_KINDS_CATALOG[node.kind];
  const params = (node.params ?? {}) as Record<string, unknown>;
  const set = (k: string, v: unknown) => {
    const next = { ...params };
    if (v === undefined) delete next[k];
    else next[k] = v;
    onChange({ ...node, params: next as never });
  };
  return (
    <div className="space-y-4">
      <div>
        <div className="text-sm font-semibold">{desc.label}</div>
        <p className="mt-0.5 text-xs text-muted-foreground">{desc.description}</p>
      </div>
      {node.kind !== "start" ? (
        <div className="space-y-1.5">
          <Label htmlFor="node-title">Title</Label>
          <Input
            id="node-title"
            disabled={readOnly}
            value={node.title ?? ""}
            placeholder={desc.label}
            onChange={(e) => onChange({ ...node, title: e.target.value || undefined })}
            maxLength={60}
          />
        </div>
      ) : null}
      <div className={cn("space-y-4", readOnly && "opacity-80")}>
        {desc.params.map((d) => (
          <ParamField key={d.key} d={d} value={params[d.key]} onChange={(v) => set(d.key, v)} disabled={readOnly} />
        ))}
      </div>
    </div>
  );
}
