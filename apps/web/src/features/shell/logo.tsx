import { cn } from "@/shared/lib/cn";

/** The mark: a coral hexagon (a hypothesis, bounded) around an "A". Inline SVG, theme-aware. */
export function Logo({ className, withText = true }: { className?: string; withText?: boolean }) {
  return (
    <span className={cn("inline-flex items-center gap-2.5", className)}>
      <svg viewBox="0 0 32 32" className="size-8 shrink-0" aria-hidden>
        <rect width="32" height="32" rx="9" className="fill-foreground" />
        <path d="M16 5 26 10.5v11L16 27 6 21.5v-11Z" fill="none" stroke="var(--primary)" strokeWidth="2.4" strokeLinejoin="round" />
        <path
          d="m11.5 20 4.5-10 4.5 10m-7.4-3.6h5.8"
          fill="none"
          className="stroke-background"
          strokeWidth="2.2"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      </svg>
      {withText ? (
        <span className="leading-tight">
          <span className="block text-[15px] font-semibold tracking-[-0.01em]">Agentic Security Review</span>
          <span className="block text-[11px] text-muted-foreground">control plane</span>
        </span>
      ) : null}
    </span>
  );
}
