import { useTranslation } from "react-i18next";
import { useLive } from "@/shared/api/live";
import { cn } from "@/shared/lib/cn";
import { Tip } from "@/shared/ui";

export function LiveDot({ className, withLabel }: { className?: string; withLabel?: boolean }) {
  const { t } = useTranslation();
  const { state } = useLive();
  const label = state === "live" ? t("common.live") : state === "connecting" ? t("common.connecting") : t("common.offline");
  return (
    <Tip content={label}>
      <span role="status" aria-live="polite" className={cn("inline-flex items-center gap-1.5 text-xs text-muted-foreground", className)}>
        <span className="relative inline-flex size-2">
          {state === "live" ? <span className="absolute inset-0 animate-ping rounded-full bg-success/60" /> : null}
          <span
            className={cn(
              "relative size-2 rounded-full",
              state === "live" ? "bg-success" : state === "connecting" ? "bg-warning" : "bg-subtle-foreground",
            )}
          />
        </span>
        {withLabel ? label : <span className="sr-only">{label}</span>}
      </span>
    </Tip>
  );
}
