import { useQuery } from "@tanstack/react-query";
import { useNavigate } from "@tanstack/react-router";
import { Boxes, GitBranchPlus, Moon, Network, Plug } from "lucide-react";
import { Dialog as D } from "radix-ui";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { SeverityBadge } from "@/entities";
import { api, unwrap } from "@/shared/api/client";
import { useDebounced } from "@/shared/lib/hooks";
import { useTheme } from "@/shared/theme/theme";
import { Command, CommandEmpty, CommandGroup, CommandInput, CommandItem, CommandList } from "@/shared/ui";
import { NAV } from "./nav";

export function CommandPalette({ open, onOpenChange }: { open: boolean; onOpenChange(o: boolean): void }) {
  const { t } = useTranslation();
  const navigate = useNavigate();
  const { toggle } = useTheme();
  const [q, setQ] = useState("");
  const dq = useDebounced(q, 200);
  const hits = useQuery({
    queryKey: ["palette", dq],
    enabled: open && dq.trim().length >= 2,
    queryFn: () => unwrap(api.api.hypotheses.get({ query: { q: dq, limit: 8, review: undefined } })),
  });
  const runs = useQuery({
    queryKey: ["palette", "runs"],
    enabled: open,
    queryFn: () => unwrap(api.api.runs.get({ query: { limit: 6 } })),
    staleTime: 10_000,
  });
  const go = (to: string, params?: Record<string, string>) => {
    onOpenChange(false);
    setQ("");
    void navigate({ to, params } as never);
  };
  return (
    <D.Root open={open} onOpenChange={onOpenChange}>
      <D.Portal>
        <D.Overlay className="fixed inset-0 z-50 bg-black/45 backdrop-blur-[2px]" />
        <D.Content className="fixed top-[12vh] left-1/2 z-50 w-[calc(100vw-2rem)] max-w-xl -translate-x-1/2 overflow-hidden rounded-xl border border-border shadow-[var(--shadow-pop)]">
          <D.Title className="sr-only">{t("common.search")}</D.Title>
          <D.Description className="sr-only">{t("common.searchPlaceholder")}</D.Description>
          <Command shouldFilter={false} loop>
            <CommandInput value={q} onValueChange={setQ} placeholder={t("common.searchPlaceholder")} autoFocus />
            <CommandList>
              <CommandEmpty>{t("hb.empty.title")}</CommandEmpty>
              {hits.data?.items.length ? (
                <CommandGroup heading={t("nav.hypotheses")}>
                  {hits.data.items.map((h) => (
                    <CommandItem key={h.id} value={`h-${h.id}`} onSelect={() => go("/hypotheses/$findingId", { findingId: h.id })}>
                      <SeverityBadge severity={h.severity} compact />
                      <span className="min-w-0 flex-1 truncate">{h.title}</span>
                      <span className="truncate font-mono text-[11px] text-subtle-foreground">{h.repository}</span>
                    </CommandItem>
                  ))}
                </CommandGroup>
              ) : null}
              {!q && (
                <>
                  <CommandGroup heading={t("common.open")}>
                    {NAV.flatMap((g) => g.items).map((it) => (
                      <CommandItem key={it.to} value={it.to} onSelect={() => go(it.to)}>
                        <it.icon />
                        {t(`nav.${it.label}`)}
                      </CommandItem>
                    ))}
                  </CommandGroup>
                  <CommandGroup heading={t("common.more")}>
                    <CommandItem value="new-run" onSelect={() => go("/validation/new")}>
                      <GitBranchPlus />
                      {t("runs.new")}
                    </CommandItem>
                    <CommandItem value="add-connector" onSelect={() => go("/connectors/new")}>
                      <Plug />
                      {t("connectors.add")}
                    </CommandItem>
                    <CommandItem value="new-strategy" onSelect={() => go("/strategies")}>
                      <Network />
                      {t("studio.newStrategy")}
                    </CommandItem>
                    <CommandItem
                      value="theme"
                      onSelect={() => {
                        toggle();
                        onOpenChange(false);
                      }}
                    >
                      <Moon />
                      {t("common.theme.toggle")}
                    </CommandItem>
                  </CommandGroup>
                  {runs.data?.length ? (
                    <CommandGroup heading={t("nav.runs")}>
                      {runs.data.map((r) => (
                        <CommandItem key={r.id} value={`r-${r.id}`} onSelect={() => go("/validation/runs/$runId", { runId: r.id })}>
                          <Boxes />
                          <span className="truncate">{r.name}</span>
                        </CommandItem>
                      ))}
                    </CommandGroup>
                  ) : null}
                </>
              )}
            </CommandList>
          </Command>
        </D.Content>
      </D.Portal>
    </D.Root>
  );
}
