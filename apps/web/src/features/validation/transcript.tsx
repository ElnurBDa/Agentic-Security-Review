/** The multi-agent conversation of one job: who said what, with what confidence, citing which code. */
import { useQuery } from "@tanstack/react-query";
import { ChevronRight, FileCode2 } from "lucide-react";
import { useTranslation } from "react-i18next";
import { OutcomeBadge, RoleAvatar, StrategyChip } from "@/entities";
import { api, unwrap } from "@/shared/api/client";
import { qk } from "@/shared/api/keys";
import { cn } from "@/shared/lib/cn";
import { fmtDuration, fmtNumber } from "@/shared/lib/format";
import { Badge, ErrorState, Sheet, Skeleton } from "@/shared/ui";

type Step = { seq: number; role: string; label: string; model: string; input: string; output: unknown; tokens: number; ms: number };
type Parsed = {
  stance?: string;
  outcome?: string;
  confidence?: number;
  reasoning?: string;
  argument?: string;
  citations?: { file?: string; line?: number; note?: string }[];
};

function parse(output: unknown): Parsed | null {
  if (output && typeof output === "object") return output as Parsed;
  if (typeof output !== "string") return null;
  const s = output.replace(/<think>[\s\S]*?<\/think>/gi, "");
  const a = s.indexOf("{"),
    b = s.lastIndexOf("}");
  if (a < 0 || b < a) return null;
  try {
    return JSON.parse(s.slice(a, b + 1)) as Parsed;
  } catch {
    return null;
  }
}

const STANCE: Record<string, { label: string; outcome: string }> = {
  supported: { label: "supports", outcome: "supported_tp" },
  contradicted: { label: "rebuts", outcome: "refuted_fp" },
  hardening: { label: "hardening", outcome: "hardening" },
  unresolved: { label: "unresolved", outcome: "inconclusive" },
};

function Message({ step }: { step: Step }) {
  const { t } = useTranslation();
  const p = parse(step.output);
  const text = p?.reasoning ?? p?.argument ?? (typeof step.output === "string" ? step.output : JSON.stringify(step.output));
  const verdict = p?.outcome ?? (p?.stance ? STANCE[p.stance]?.outcome : undefined);
  return (
    <li className="flex gap-3">
      <RoleAvatar role={step.role} />
      <div className="min-w-0 flex-1 rounded-xl rounded-tl-sm border border-border bg-surface px-3.5 py-2.5">
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <span className="font-semibold text-foreground">{step.label}</span>
          <span className="text-subtle-foreground">{t(`enum.role.${step.role as "av"}`, { defaultValue: step.role })}</span>
          {p?.stance ? <span className="text-muted-foreground">{STANCE[p.stance]?.label ?? p.stance}</span> : null}
          {verdict ? (
            <OutcomeBadge outcome={verdict} confidence={p?.confidence} />
          ) : p?.confidence != null ? (
            <Badge>{Math.round(p.confidence * 100)}%</Badge>
          ) : null}
          <span className="ml-auto text-[11px] text-subtle-foreground tabular">
            {step.model} · {fmtNumber(step.tokens)} tok · {fmtDuration(step.ms)}
          </span>
        </div>
        <p className="mt-1.5 text-[13px] leading-relaxed whitespace-pre-wrap text-foreground/90">{text}</p>
        {p?.citations?.length ? (
          <ul className="mt-2 flex flex-wrap gap-1.5">
            {p.citations.map((c, i) => (
              <li
                key={i}
                className="inline-flex max-w-full items-center gap-1 rounded-md bg-surface-2 px-1.5 py-0.5 font-mono text-[11px] text-muted-foreground"
                title={c.note}
              >
                <FileCode2 className="size-3 shrink-0" />
                <span className="truncate">
                  {c.file}
                  {c.line ? `:${c.line}` : ""}
                </span>
              </li>
            ))}
          </ul>
        ) : null}
        <details className="group mt-2">
          <summary className="flex cursor-pointer list-none items-center gap-1 text-[11px] text-subtle-foreground hover:text-foreground">
            <ChevronRight className="size-3 transition-transform group-open:rotate-90" />
            prompt
          </summary>
          <pre className="mt-1.5 max-h-56 overflow-auto rounded-md bg-surface-2 p-2 text-[11px] leading-relaxed whitespace-pre-wrap text-muted-foreground">
            {step.input}
          </pre>
        </details>
      </div>
    </li>
  );
}

export function TranscriptView({ jobId }: { jobId: string }) {
  const { t } = useTranslation();
  const q = useQuery({
    queryKey: qk.transcript(jobId),
    queryFn: () => unwrap(api.api.jobs({ id: jobId }).transcript.get()),
    staleTime: Number.POSITIVE_INFINITY,
    retry: false,
  });
  if (q.isLoading)
    return (
      <div className="space-y-3 p-5">
        {[1, 2, 3].map((i) => (
          <Skeleton key={i} className="h-24" />
        ))}
      </div>
    );
  if (q.isError)
    return (
      <div className="p-5">
        <ErrorState error={q.error} />
      </div>
    );
  const d = q.data as unknown as { strategy?: string; model?: string; steps: Step[]; notes: { label: string; data: unknown }[] };
  const total = d.steps.reduce((a, s) => a + s.tokens, 0);
  return (
    <div className="space-y-4 p-5">
      <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
        <StrategyChip strategy={d.strategy} />
        <span>{d.model}</span>
        <span>
          · {d.steps.length} calls · {fmtNumber(total)} tokens
        </span>
      </div>
      {!d.steps.length ? (
        <p className="text-sm text-muted-foreground">{t("runs.transcript.empty")}</p>
      ) : (
        <ol className="space-y-3">
          {d.steps.map((s) => (
            <Message key={s.seq} step={s} />
          ))}
        </ol>
      )}
      {d.notes.length ? (
        <div>
          <div className="mb-1.5 text-xs font-medium text-muted-foreground">{t("runs.transcript.notes")}</div>
          <ul className="space-y-1">
            {d.notes.map((n, i) => (
              <li
                key={i}
                className={cn(
                  "rounded-md bg-surface-2 px-2 py-1 font-mono text-[11px] text-muted-foreground",
                  /downgrade|escalate|abort|cap/.test(n.label) && "bg-warning/10 text-warning",
                )}
              >
                <span className="font-semibold">{n.label}</span> {typeof n.data === "string" ? n.data : JSON.stringify(n.data)}
              </li>
            ))}
          </ul>
        </div>
      ) : null}
    </div>
  );
}

export function TranscriptSheet({ jobId, title, onClose }: { jobId: string | null; title?: string; onClose(): void }) {
  const { t } = useTranslation();
  return (
    <Sheet open={!!jobId} onOpenChange={(o) => !o && onClose()} title={t("runs.transcript.title")} description={title}>
      {jobId ? <TranscriptView jobId={jobId} /> : null}
    </Sheet>
  );
}
