/** Renders a connector's fields from its definition (adding a scanner never touches the UI). Secrets are write-only inputs. */
import { useTranslation } from "react-i18next";
import { FieldHint, Input, Label, Select, Switch, Textarea } from "@/shared/ui";
import type { FieldDef } from "./queries";

export type Values = Record<string, unknown>;

export function initialValues(fields: FieldDef[], current: Values = {}): Values {
  return Object.fromEntries(
    fields
      .filter((f) => f.type !== "secret")
      .map((f) => [f.key, current[f.key] ?? f.default ?? (f.type === "boolean" ? false : f.type === "list" ? [] : "")]),
  );
}

export function SchemaForm({
  fields,
  values,
  onChange,
  secrets,
  onSecret,
  secretState,
  errors,
  disabled,
}: {
  fields: FieldDef[];
  values: Values;
  onChange(v: Values): void;
  secrets: Record<string, string>;
  onSecret(field: string, v: string): void;
  secretState?: Record<string, { set: boolean; hint: string | null }>;
  errors?: Record<string, string>;
  disabled?: boolean;
}) {
  const { t } = useTranslation();
  const set = (k: string, v: unknown) => onChange({ ...values, [k]: v });
  return (
    <div className="grid gap-4 sm:grid-cols-2">
      {fields.map((f) => {
        const id = `f-${f.key}`;
        const err = errors?.[f.key];
        const wide = f.type === "textarea" || f.type === "list" || f.type === "url";
        let control: React.ReactNode;
        switch (f.type) {
          case "boolean":
            control = (
              <div className="flex h-9 items-center">
                <Switch id={id} disabled={disabled} checked={values[f.key] === true} onCheckedChange={(v) => set(f.key, v)} />
              </div>
            );
            break;
          case "select":
            control = (
              <Select
                disabled={disabled}
                value={String(values[f.key] ?? "")}
                onValueChange={(v) => set(f.key, v)}
                options={(f.options ?? []).map((o) => ({ value: o.value, label: o.label }))}
              />
            );
            break;
          case "textarea":
            control = (
              <Textarea
                id={id}
                disabled={disabled}
                value={String(values[f.key] ?? "")}
                placeholder={f.placeholder}
                onChange={(e) => set(f.key, e.target.value)}
              />
            );
            break;
          case "list":
            control = (
              <Input
                id={id}
                disabled={disabled}
                value={Array.isArray(values[f.key]) ? (values[f.key] as string[]).join(", ") : String(values[f.key] ?? "")}
                placeholder={f.placeholder}
                onChange={(e) =>
                  set(
                    f.key,
                    e.target.value
                      .split(",")
                      .map((x) => x.trim())
                      .filter(Boolean),
                  )
                }
              />
            );
            break;
          case "secret": {
            const st = secretState?.[f.key];
            control = (
              <Input
                id={id}
                type="password"
                autoComplete="new-password"
                disabled={disabled}
                value={secrets[f.key] ?? ""}
                placeholder={
                  st?.set ? `${t("connectors.secretSet")} ${st.hint ?? ""} — ${t("connectors.secretReplace").toLowerCase()}` : f.placeholder
                }
                onChange={(e) => onSecret(f.key, e.target.value)}
                aria-invalid={!!err || undefined}
              />
            );
            break;
          }
          default:
            control = (
              <Input
                id={id}
                type={f.type === "number" ? "number" : f.type === "url" ? "url" : "text"}
                disabled={disabled}
                value={String(values[f.key] ?? "")}
                placeholder={f.placeholder}
                onChange={(e) => set(f.key, f.type === "number" ? Number(e.target.value) : e.target.value)}
                aria-invalid={!!err || undefined}
              />
            );
        }
        return (
          <div key={f.key} className={wide ? "space-y-1.5 sm:col-span-2" : "space-y-1.5"}>
            <Label htmlFor={id}>
              {f.label}
              {f.required ? <span className="text-danger"> *</span> : null}
            </Label>
            {control}
            {err ? <p className="text-xs text-danger">{err}</p> : f.help ? <FieldHint>{f.help}</FieldHint> : null}
          </div>
        );
      })}
    </div>
  );
}
