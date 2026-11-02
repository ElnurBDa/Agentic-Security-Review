import { useTranslation } from "react-i18next";
import { cn } from "@/shared/lib/cn";
import { Tip } from "@/shared/ui";

const ORDER = ["supported_tp", "refuted_fp", "hardening", "inconclusive", "pending"] as const;
const VIZ: Record<string, string> = {
  supported_tp: "var(--viz-tp)",
  refuted_fp: "var(--viz-fp)",
  hardening: "var(--viz-hardening)",
  inconclusive: "var(--viz-inconclusive)",
  pending: "var(--viz-pending)",
  none: "var(--chart-7)",
};

/** Part-to-whole of a run's outcomes (2px gaps; values in the tooltip and the legend text). */
export function OutcomeBar({
  outcomes,
  className,
  withLegend,
}: {
  outcomes: Record<string, number>;
  className?: string;
  withLegend?: boolean;
}) {
  const { t } = useTranslation();
  const keys = [...ORDER, "none"].filter((k) => outcomes[k]);
  const total = keys.reduce((a, k) => a + (outcomes[k] ?? 0), 0);
  if (!total) return <div className={cn("h-2 rounded-full bg-surface-2", className)} />;
  const label = (k: string) => (k === "none" ? "no write (human decision kept)" : t(`enum.outcome.${k as "supported_tp"}`));
  return (
    <div className={className}>
      <Tip content={keys.map((k) => `${label(k)}: ${outcomes[k]}`).join(" · ")}>
        <div
          className="flex h-2 gap-[2px] overflow-hidden rounded-full"
          role="img"
          aria-label={keys.map((k) => `${label(k)} ${outcomes[k]}`).join(", ")}
        >
          {keys.map((k) => (
            <div key={k} style={{ flexGrow: outcomes[k], background: VIZ[k] }} />
          ))}
        </div>
      </Tip>
      {withLegend ? (
        <ul className="mt-2 flex flex-wrap gap-x-3 gap-y-1 text-xs text-muted-foreground">
          {keys.map((k) => (
            <li key={k} className="inline-flex items-center gap-1.5">
              <span className="size-2 rounded-[2px]" style={{ background: VIZ[k] }} />
              {label(k)} <span className="tabular font-medium text-foreground">{outcomes[k]}</span>
            </li>
          ))}
        </ul>
      ) : null}
    </div>
  );
}
