/** Skeletons, empty / error states, callouts, keyboard hints. */
import { AlertTriangle, Info, type LucideIcon, RotateCw, ShieldAlert } from "lucide-react";
import type { ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { cn } from "@/shared/lib/cn";
import { Button } from "./button";

export function Skeleton({ className }: { className?: string }) {
  return <div className={cn("animate-pulse rounded-md bg-surface-3/70", className)} aria-hidden />;
}

export function EmptyState({
  icon: Icon,
  title,
  body,
  action,
  className,
}: {
  icon?: LucideIcon;
  title: ReactNode;
  body?: ReactNode;
  action?: ReactNode;
  className?: string;
}) {
  return (
    <div
      className={cn(
        "flex flex-col items-center justify-center gap-3 rounded-xl border border-dashed border-border px-6 py-12 text-center",
        className,
      )}
    >
      {Icon ? (
        <div className="grid size-11 place-items-center rounded-xl bg-primary-soft text-primary-soft-foreground">
          <Icon className="size-5" />
        </div>
      ) : null}
      <div className="max-w-sm">
        <p className="font-medium">{title}</p>
        {body ? <p className="mt-1 text-sm text-muted-foreground">{body}</p> : null}
      </div>
      {action}
    </div>
  );
}

export function ErrorState({ error, onRetry, className }: { error: unknown; onRetry?: () => void; className?: string }) {
  const { t } = useTranslation();
  const status = (error as { status?: number } | null)?.status;
  const forbidden = status === 403;
  return (
    <div role="alert" className={cn("flex items-start gap-3 rounded-xl border border-danger/30 bg-danger/6 p-4 text-sm", className)}>
      {forbidden ? (
        <ShieldAlert className="mt-0.5 size-4 shrink-0 text-danger" />
      ) : (
        <AlertTriangle className="mt-0.5 size-4 shrink-0 text-danger" />
      )}
      <div className="min-w-0 flex-1">
        <p className="font-medium">{forbidden ? t("common.noAccess") : t("common.errorTitle")}</p>
        <p className="mt-0.5 break-words text-muted-foreground">{error instanceof Error ? error.message : String(error)}</p>
      </div>
      {onRetry ? (
        <Button size="sm" variant="outline" onClick={onRetry}>
          <RotateCw />
          {t("common.retry")}
        </Button>
      ) : null}
    </div>
  );
}

export function Callout({
  tone = "info",
  title,
  children,
  className,
  icon,
}: {
  tone?: "info" | "warning" | "danger" | "primary";
  title?: ReactNode;
  children?: ReactNode;
  className?: string;
  icon?: LucideIcon;
}) {
  const Icon = icon ?? (tone === "info" ? Info : AlertTriangle);
  const tones = {
    info: "border-info/25 bg-info/7 [&>svg]:text-info",
    warning: "border-warning/30 bg-warning/8 [&>svg]:text-warning",
    danger: "border-danger/30 bg-danger/7 [&>svg]:text-danger",
    primary: "border-primary/25 bg-primary-soft [&>svg]:text-primary",
  };
  return (
    <div className={cn("flex gap-3 rounded-lg border p-3 text-sm", tones[tone], className)}>
      <Icon className="mt-0.5 size-4 shrink-0" />
      <div className="min-w-0">
        {title ? <p className="font-medium">{title}</p> : null}
        {children ? <div className={cn("text-muted-foreground", title && "mt-0.5")}>{children}</div> : null}
      </div>
    </div>
  );
}

export function Kbd({ children, className }: { children: ReactNode; className?: string }) {
  return (
    <kbd
      className={cn(
        "inline-flex h-5 min-w-5 items-center justify-center rounded border border-border bg-surface-2 px-1 font-sans text-[11px] font-medium text-muted-foreground",
        className,
      )}
    >
      {children}
    </kbd>
  );
}

export function PageHeader({
  title,
  description,
  actions,
  eyebrow,
  className,
}: {
  title: ReactNode;
  description?: ReactNode;
  actions?: ReactNode;
  eyebrow?: ReactNode;
  className?: string;
}) {
  return (
    <div className={cn("flex flex-wrap items-end justify-between gap-x-6 gap-y-3", className)}>
      <div className="min-w-0">
        {eyebrow ? <div className="mb-1 text-xs font-medium text-muted-foreground">{eyebrow}</div> : null}
        <h1 className="text-[22px] font-semibold leading-tight tracking-[-0.02em] sm:text-2xl">{title}</h1>
        {description ? <p className="mt-1 max-w-3xl text-sm text-muted-foreground">{description}</p> : null}
      </div>
      {actions ? <div className="flex flex-wrap items-center gap-2">{actions}</div> : null}
    </div>
  );
}

export function SectionTitle({ children, aside, className }: { children: ReactNode; aside?: ReactNode; className?: string }) {
  return (
    <div className={cn("mb-2 flex items-center justify-between gap-3", className)}>
      <h2 className="text-[13px] font-semibold text-muted-foreground uppercase tracking-[0.04em]">{children}</h2>
      {aside}
    </div>
  );
}
