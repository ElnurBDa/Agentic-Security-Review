import { Check, Minus } from "lucide-react";
import { Checkbox as C, Progress as P, Slider as SL, Switch as SW, ToggleGroup as TG } from "radix-ui";
import type { ReactNode } from "react";
import { cn } from "@/shared/lib/cn";

export function Checkbox({
  checked,
  onCheckedChange,
  className,
  ...p
}: {
  checked: boolean | "indeterminate";
  onCheckedChange(v: boolean): void;
  className?: string;
  "aria-label"?: string;
  id?: string;
  disabled?: boolean;
}) {
  return (
    <C.Root
      checked={checked}
      onCheckedChange={(v) => onCheckedChange(v === true)}
      className={cn(
        "peer grid size-4 shrink-0 place-items-center rounded-[5px] border border-border-strong bg-surface transition-colors data-[state=checked]:border-primary data-[state=checked]:bg-primary data-[state=indeterminate]:border-primary data-[state=indeterminate]:bg-primary text-primary-foreground focus-visible:ring-2 focus-visible:ring-primary/30",
        className,
      )}
      {...p}
    >
      <C.Indicator>
        {checked === "indeterminate" ? <Minus className="size-3" strokeWidth={3} /> : <Check className="size-3" strokeWidth={3} />}
      </C.Indicator>
    </C.Root>
  );
}

export function Switch({
  checked,
  onCheckedChange,
  className,
  ...p
}: {
  checked: boolean;
  onCheckedChange(v: boolean): void;
  className?: string;
  "aria-label"?: string;
  id?: string;
  disabled?: boolean;
}) {
  return (
    <SW.Root
      checked={checked}
      onCheckedChange={onCheckedChange}
      className={cn(
        "relative inline-flex h-5 w-9 shrink-0 items-center rounded-full border border-transparent bg-surface-3 transition-colors data-[state=checked]:bg-primary disabled:opacity-50",
        className,
      )}
      {...p}
    >
      <SW.Thumb className="block size-4 translate-x-0.5 rounded-full bg-white shadow transition-transform data-[state=checked]:translate-x-[18px]" />
    </SW.Root>
  );
}

export function Slider({
  value,
  onValueChange,
  min = 0,
  max = 1,
  step = 0.05,
  className,
  "aria-label": ariaLabel,
}: {
  value: number;
  onValueChange(v: number): void;
  min?: number;
  max?: number;
  step?: number;
  className?: string;
  "aria-label"?: string;
}) {
  return (
    <SL.Root
      value={[value]}
      min={min}
      max={max}
      step={step}
      onValueChange={(v) => onValueChange(v[0] ?? value)}
      className={cn("relative flex h-5 w-full touch-none select-none items-center", className)}
    >
      <SL.Track className="relative h-1.5 grow overflow-hidden rounded-full bg-surface-3">
        <SL.Range className="absolute h-full bg-primary" />
      </SL.Track>
      <SL.Thumb
        aria-label={ariaLabel}
        className="block size-4 rounded-full border-2 border-primary bg-surface shadow focus-visible:ring-4 focus-visible:ring-primary/25 focus-visible:outline-none"
      />
    </SL.Root>
  );
}

export function Progress({
  value,
  className,
  indeterminate,
  tone = "primary",
}: {
  value: number;
  className?: string;
  indeterminate?: boolean;
  tone?: "primary" | "success";
}) {
  return (
    <P.Root
      value={indeterminate ? null : value}
      className={cn("relative h-1.5 w-full overflow-hidden rounded-full bg-surface-3", className)}
    >
      <P.Indicator
        className={cn(
          "h-full rounded-full transition-[width] duration-500",
          tone === "success" ? "bg-success" : "bg-primary",
          indeterminate && "w-2/5 animate-[var(--animate-indeterminate)]",
        )}
        style={indeterminate ? undefined : { width: `${Math.max(0, Math.min(100, value))}%` }}
      />
    </P.Root>
  );
}

export function Segmented<T extends string>({
  value,
  onValueChange,
  options,
  className,
  size = "md",
  ariaLabel,
}: {
  value: T;
  onValueChange(v: T): void;
  options: { value: T; label: ReactNode; count?: number }[];
  className?: string;
  size?: "sm" | "md";
  ariaLabel?: string;
}) {
  return (
    <TG.Root
      type="single"
      value={value}
      onValueChange={(v) => v && onValueChange(v as T)}
      aria-label={ariaLabel}
      className={cn("inline-flex items-center gap-0.5 rounded-lg border border-border bg-surface-2 p-0.5", className)}
    >
      {options.map((o) => (
        <TG.Item
          key={o.value}
          value={o.value}
          className={cn(
            "inline-flex items-center gap-1.5 rounded-md px-2.5 font-medium text-muted-foreground transition-colors hover:text-foreground data-[state=on]:bg-surface data-[state=on]:text-foreground data-[state=on]:shadow-[var(--shadow-soft)]",
            size === "sm" ? "h-7 text-xs" : "h-8 text-[13px]",
          )}
        >
          {o.label}
          {o.count !== undefined ? <span className="tabular text-[11px] text-subtle-foreground">{o.count}</span> : null}
        </TG.Item>
      ))}
    </TG.Root>
  );
}
