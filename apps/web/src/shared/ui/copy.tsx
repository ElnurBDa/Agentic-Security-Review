import { Check, Copy } from "lucide-react";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { cn } from "@/shared/lib/cn";
import { Button } from "./button";

export function CopyButton({ value, className, label }: { value: string; className?: string; label?: string }) {
  const { t } = useTranslation();
  const [done, setDone] = useState(false);
  return (
    <Button
      size={label ? "sm" : "icon-sm"}
      variant="ghost"
      className={className}
      aria-label={label ?? t("common.copy")}
      onClick={async () => {
        try {
          await navigator.clipboard.writeText(value);
          setDone(true);
          setTimeout(() => setDone(false), 1500);
        } catch {
          /* clipboard blocked */
        }
      }}
    >
      {done ? <Check className="text-success" /> : <Copy />}
      {label ? (done ? t("common.copied") : label) : null}
    </Button>
  );
}

export function SecretValue({ value, className }: { value: string; className?: string }) {
  return (
    <div className={cn("flex items-center gap-2 rounded-lg border border-primary/30 bg-primary-soft px-3 py-2", className)}>
      <code className="min-w-0 flex-1 break-all font-mono text-[13px] text-primary-soft-foreground">{value}</code>
      <CopyButton value={value} />
    </div>
  );
}

export function CodeSnippet({ code, className }: { code: string; className?: string }) {
  return (
    <div className={cn("group relative", className)}>
      <pre className="max-h-80 overflow-auto rounded-lg border border-border bg-surface-2 p-3 font-mono text-[12.5px] leading-relaxed">
        {code}
      </pre>
      <CopyButton
        value={code}
        className="absolute top-2 right-2 bg-surface opacity-0 shadow-sm transition-opacity group-hover:opacity-100 focus-visible:opacity-100"
      />
    </div>
  );
}
