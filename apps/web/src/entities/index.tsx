/**
 * Domain presentation — one component per domain concept, used everywhere (a TP looks the same on
 * every page). Colour is never the only signal: every outcome / severity also carries an icon or
 * a glyph, and full text for assistive tech.
 */
import type { AgentRole, ConnectorStatus, DispositionState, JobStatus, Outcome, RunStatus, Severity } from "@agentic-security-review/domain";
import {
  AlertOctagon,
  Ban,
  Brain,
  CheckCircle2,
  CircleDashed,
  CircleDot,
  Clock,
  Gavel,
  HelpCircle,
  Hourglass,
  Loader2,
  type LucideIcon,
  Scale,
  ShieldAlert,
  ShieldCheck,
  ShieldQuestion,
  Sparkles,
  Swords,
  Wrench,
  XCircle,
} from "lucide-react";
import { useTranslation } from "react-i18next";
import { cn } from "@/shared/lib/cn";
import { Tip } from "@/shared/ui";

// ─── severity ──────────────────────────────────────────────────────────────────
const SEV_CLASS: Record<Severity, string> = {
  critical: "text-sev-critical bg-sev-critical/12 border-sev-critical/25",
  high: "text-sev-high bg-sev-high/12 border-sev-high/25",
  medium: "text-sev-medium bg-sev-medium/12 border-sev-medium/25",
  low: "text-sev-low bg-sev-low/12 border-sev-low/25",
  info: "text-sev-info bg-sev-info/12 border-sev-info/25",
};
const SEV_BARS: Record<Severity, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
export const SEV_VAR: Record<Severity, string> = {
  critical: "var(--sev-critical)",
  high: "var(--sev-high)",
  medium: "var(--sev-medium)",
  low: "var(--sev-low)",
  info: "var(--sev-info)",
};

export function SeverityBadge({ severity, compact, className }: { severity: string; compact?: boolean; className?: string }) {
  const { t } = useTranslation();
  const s = (severity in SEV_CLASS ? severity : "info") as Severity;
  return (
    <span
      className={cn("inline-flex h-5 items-center gap-1.5 rounded-md border px-1.5 text-[11.5px] font-semibold", SEV_CLASS[s], className)}
      title={t(`enum.severity.${s}`)}
    >
      <span className="flex items-end gap-px" aria-hidden>
        {[1, 2, 3, 4].map((i) => (
          <span
            key={i}
            className={cn("w-[3px] rounded-[1px] bg-current", i <= SEV_BARS[s] ? "opacity-100" : "opacity-25")}
            style={{ height: 3 + i * 2 }}
          />
        ))}
      </span>
      {compact ? <span className="sr-only">{t(`enum.severity.${s}`)}</span> : t(`enum.severity.${s}`)}
    </span>
  );
}

// ─── outcomes ──────────────────────────────────────────────────────────────────
export const OUTCOME_META: Record<Outcome, { icon: LucideIcon; cls: string; color: string }> = {
  supported_tp: { icon: ShieldAlert, cls: "text-outcome-tp bg-outcome-tp/12 border-outcome-tp/25", color: "var(--outcome-tp)" },
  refuted_fp: { icon: ShieldCheck, cls: "text-outcome-fp bg-outcome-fp/12 border-outcome-fp/25", color: "var(--outcome-fp)" },
  hardening: {
    icon: Wrench,
    cls: "text-outcome-hardening bg-outcome-hardening/12 border-outcome-hardening/25",
    color: "var(--outcome-hardening)",
  },
  inconclusive: {
    icon: ShieldQuestion,
    cls: "text-outcome-inconclusive bg-outcome-inconclusive/12 border-outcome-inconclusive/25",
    color: "var(--outcome-inconclusive)",
  },
  pending: {
    icon: Hourglass,
    cls: "text-outcome-pending bg-outcome-pending/12 border-outcome-pending/25",
    color: "var(--outcome-pending)",
  },
};

export function OutcomeBadge({
  outcome,
  confidence,
  by,
  className,
  short,
}: {
  outcome: string | null | undefined;
  confidence?: number | null;
  by?: "ai" | "human" | null;
  className?: string;
  short?: boolean;
}) {
  const { t } = useTranslation();
  if (!outcome) return <span className="text-xs text-subtle-foreground">—</span>;
  const o = (outcome in OUTCOME_META ? outcome : "inconclusive") as Outcome;
  const m = OUTCOME_META[o];
  return (
    <Tip content={t(`enum.outcomeLong.${o}`)}>
      <span className={cn("inline-flex h-5 items-center gap-1 rounded-md border px-1.5 text-[11.5px] font-semibold", m.cls, className)}>
        <m.icon className="size-3" aria-hidden />
        {short ? null : t(`enum.outcome.${o}`)}
        {confidence != null ? <span className="tabular font-normal opacity-75">{Math.round(confidence * 100)}%</span> : null}
        {by ? <span className="ml-0.5 font-normal opacity-70">· {by === "human" ? "human" : "AI"}</span> : null}
      </span>
    </Tip>
  );
}

// ─── statuses ──────────────────────────────────────────────────────────────────
const RUN_STATUS: Record<RunStatus, { icon: LucideIcon; cls: string; spin?: boolean }> = {
  queued: { icon: Clock, cls: "text-muted-foreground bg-surface-2 border-border" },
  running: { icon: Loader2, cls: "text-primary bg-primary-soft border-primary/20", spin: true },
  completed: { icon: CheckCircle2, cls: "text-success bg-success/10 border-success/20" },
  cancelled: { icon: Ban, cls: "text-muted-foreground bg-surface-2 border-border" },
  failed: { icon: XCircle, cls: "text-danger bg-danger/10 border-danger/25" },
};
export function RunStatusBadge({ status }: { status: string }) {
  const { t } = useTranslation();
  const s = (status in RUN_STATUS ? status : "queued") as RunStatus;
  const m = RUN_STATUS[s];
  return (
    <span className={cn("inline-flex h-6 items-center gap-1.5 rounded-full border px-2 text-xs font-medium", m.cls)}>
      <m.icon className={cn("size-3.5", m.spin && "animate-spin")} />
      {t(`enum.runStatus.${s}`)}
    </span>
  );
}

const JOB: Record<JobStatus, { icon: LucideIcon; cls: string; spin?: boolean }> = {
  queued: { icon: CircleDashed, cls: "text-subtle-foreground" },
  running: { icon: Loader2, cls: "text-primary", spin: true },
  succeeded: { icon: CheckCircle2, cls: "text-success" },
  failed: { icon: XCircle, cls: "text-danger" },
  cancelled: { icon: Ban, cls: "text-subtle-foreground" },
  interrupted: { icon: AlertOctagon, cls: "text-warning" },
};
export function JobStatusIcon({ status, withLabel }: { status: string; withLabel?: boolean }) {
  const { t } = useTranslation();
  const s = (status in JOB ? status : "queued") as JobStatus;
  const m = JOB[s];
  return (
    <span className={cn("inline-flex items-center gap-1.5 text-xs", m.cls)} title={t(`enum.jobStatus.${s}`)}>
      <m.icon className={cn("size-4", m.spin && "animate-spin")} aria-hidden />
      {withLabel ? t(`enum.jobStatus.${s}`) : <span className="sr-only">{t(`enum.jobStatus.${s}`)}</span>}
    </span>
  );
}

const DISP: Record<DispositionState, string> = {
  shadowed: "text-info bg-info/10 border-info/20",
  awaiting_approval: "text-warning bg-warning/12 border-warning/25",
  approved: "text-success bg-success/10 border-success/20",
  rejected: "text-muted-foreground bg-surface-2 border-border",
  executed: "text-success bg-success/14 border-success/30",
  refused: "text-danger bg-danger/10 border-danger/25",
  failed: "text-danger bg-danger/10 border-danger/25",
  queued_review: "text-outcome-inconclusive bg-outcome-inconclusive/10 border-outcome-inconclusive/20",
};
export function DispositionBadge({ state }: { state: string }) {
  const { t } = useTranslation();
  const s = (state in DISP ? state : "queued_review") as DispositionState;
  return (
    <span className={cn("inline-flex h-5 items-center rounded-md border px-1.5 text-[11.5px] font-medium", DISP[s])}>
      {t(`enum.dispositionState.${s}`)}
    </span>
  );
}

const CONN: Record<ConnectorStatus, string> = {
  healthy: "bg-success",
  degraded: "bg-warning",
  failing: "bg-danger",
  never_synced: "bg-subtle-foreground/50",
  disabled: "bg-surface-3",
};
export function StatusDot({ status, pulse }: { status: string; pulse?: boolean }) {
  const s = (status in CONN ? status : "never_synced") as ConnectorStatus;
  return (
    <span className="relative inline-flex size-2.5" aria-hidden>
      {pulse && s === "healthy" ? <span className="absolute inset-0 animate-ping rounded-full bg-success/50" /> : null}
      <span className={cn("relative inline-flex size-2.5 rounded-full", CONN[s])} />
    </span>
  );
}

// ─── agents ────────────────────────────────────────────────────────────────────
export const ROLE_META: Record<AgentRole, { icon: LucideIcon; color: string }> = {
  classifier: { icon: Sparkles, color: "var(--chart-6)" },
  triage: { icon: CircleDot, color: "var(--chart-7)" },
  av: { icon: Scale, color: "var(--chart-2)" },
  "av-anti": { icon: ShieldCheck, color: "var(--chart-4)" },
  ah: { icon: Swords, color: "var(--chart-1)" },
  judge: { icon: Gavel, color: "var(--chart-3)" },
};
export function RoleAvatar({ role, size = "md" }: { role: string; size?: "sm" | "md" }) {
  const { t } = useTranslation();
  const r = (role in ROLE_META ? role : "classifier") as AgentRole;
  const m = ROLE_META[r];
  return (
    <span
      title={t(`enum.role.${r}`)}
      className={cn("inline-grid shrink-0 place-items-center rounded-lg", size === "sm" ? "size-6" : "size-8")}
      style={{ background: `color-mix(in oklab, ${m.color} 16%, transparent)`, color: m.color }}
    >
      <m.icon className={size === "sm" ? "size-3.5" : "size-4"} aria-hidden />
    </span>
  );
}

export function ToolChip({ tool }: { tool: string }) {
  return (
    <span className="inline-flex h-5 items-center rounded-md bg-surface-2 px-1.5 font-mono text-[11px] text-muted-foreground">{tool}</span>
  );
}

export function StrategyChip({ strategy, className }: { strategy: string | null | undefined; className?: string }) {
  if (!strategy) return null;
  const composed = strategy.startsWith("graph:");
  return (
    <span
      className={cn(
        "inline-flex h-5 items-center gap-1 rounded-md border px-1.5 font-mono text-[11px]",
        composed ? "border-primary/30 bg-primary-soft text-primary-soft-foreground" : "border-border bg-surface-2 text-muted-foreground",
        className,
      )}
    >
      {composed ? <Brain className="size-3" aria-hidden /> : null}
      {strategy}
    </span>
  );
}

export function ClassBadge({ cls }: { cls: string }) {
  const { t } = useTranslation();
  return (
    <span className="inline-flex h-5 items-center rounded-md border border-border px-1.5 text-[11px] font-semibold tracking-wide text-muted-foreground uppercase">
      {t(`enum.findingClass.${cls as "sast"}`, { defaultValue: cls })}
    </span>
  );
}

export function Monogram({ text, className }: { text: string; className?: string }) {
  return (
    <span
      className={cn(
        "grid size-10 shrink-0 place-items-center rounded-xl bg-gradient-to-br from-primary/90 to-primary/60 font-bold text-[13px] tracking-tight text-primary-foreground shadow-[var(--shadow-soft)]",
        className,
      )}
      aria-hidden
    >
      {text}
    </span>
  );
}

export function UnknownIcon() {
  return <HelpCircle className="size-4 text-subtle-foreground" />;
}
