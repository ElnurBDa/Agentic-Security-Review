import { useQuery } from "@tanstack/react-query";
import { Link, useRouterState } from "@tanstack/react-router";
import { PanelLeftClose, PanelLeftOpen } from "lucide-react";
import { useTranslation } from "react-i18next";
import { dashboardOverview } from "@/features/dashboard/queries";
import { cn } from "@/shared/lib/cn";
import { Tip } from "@/shared/ui";
import { LiveDot } from "./live-dot";
import { Logo } from "./logo";
import { NAV } from "./nav";

export function SidebarNav({ collapsed, onNavigate }: { collapsed?: boolean; onNavigate?: () => void }) {
  const { t } = useTranslation();
  const path = useRouterState({ select: (s) => s.location.pathname });
  const { data: ov } = useQuery({ ...dashboardOverview, refetchInterval: 60_000 });
  const badge = (b?: "review" | "runs") =>
    (b === "review" ? ov?.review.awaitingApproval : b === "runs" ? ov?.runs.active : undefined) || undefined;
  const active = (to: string, exact?: boolean) =>
    exact ? path === to : path === to || (path.startsWith(`${to}/`) && !(to === "/validation" && path.startsWith("/validation/new")));
  return (
    <nav aria-label="Main" className="flex flex-col gap-5">
      {NAV.map((g) => (
        <div key={g.label}>
          {collapsed ? (
            <div className="mx-3 mb-2 h-px bg-border" />
          ) : (
            <div className="mb-1 px-3 text-[11px] font-semibold tracking-[0.06em] text-subtle-foreground uppercase">
              {t(`nav.${g.label}`)}
            </div>
          )}
          <ul className="flex flex-col gap-0.5">
            {g.items.map((it) => {
              const on = active(it.to, it.exact);
              const n = badge(it.badge);
              const link = (
                <Link
                  to={it.to}
                  onClick={onNavigate}
                  aria-current={on ? "page" : undefined}
                  className={cn(
                    "group relative flex h-9 items-center gap-3 rounded-lg px-3 text-[13.5px] font-medium transition-colors",
                    on ? "bg-primary-soft text-primary-soft-foreground" : "text-muted-foreground hover:bg-surface-2 hover:text-foreground",
                    collapsed && "justify-center px-0",
                  )}
                >
                  {on ? <span className="absolute top-2 bottom-2 left-0 w-[3px] rounded-r-full bg-primary" aria-hidden /> : null}
                  <it.icon className="size-[18px] shrink-0" aria-hidden />
                  {collapsed ? (
                    <span className="sr-only">{t(`nav.${it.label}`)}</span>
                  ) : (
                    <span className="truncate">{t(`nav.${it.label}`)}</span>
                  )}
                  {n ? (
                    <span
                      className={cn(
                        "tabular rounded-full bg-primary px-1.5 text-[11px] leading-[18px] font-semibold text-primary-foreground",
                        collapsed ? "absolute -top-0.5 -right-0.5" : "ml-auto",
                      )}
                    >
                      {n}
                    </span>
                  ) : null}
                </Link>
              );
              return (
                <li key={it.to}>
                  {collapsed ? (
                    <Tip content={t(`nav.${it.label}`)} side="right">
                      {link}
                    </Tip>
                  ) : (
                    link
                  )}
                </li>
              );
            })}
          </ul>
        </div>
      ))}
    </nav>
  );
}

export function Sidebar({ collapsed, onToggle }: { collapsed: boolean; onToggle(): void }) {
  const { t } = useTranslation();
  return (
    <aside
      className={cn(
        "sticky top-0 hidden h-dvh shrink-0 flex-col border-r border-border bg-surface/60 backdrop-blur lg:flex",
        collapsed ? "w-[68px]" : "w-[248px]",
      )}
    >
      <div className={cn("flex h-14 items-center border-b border-border", collapsed ? "justify-center" : "px-4")}>
        <Link to="/" aria-label="Agentic Security Review — dashboard">
          <Logo withText={!collapsed} />
        </Link>
      </div>
      <div className="flex-1 overflow-y-auto px-2.5 py-4">
        <SidebarNav collapsed={collapsed} />
      </div>
      <div className={cn("flex items-center border-t border-border px-3 py-2.5", collapsed ? "flex-col gap-2" : "justify-between")}>
        <LiveDot withLabel={!collapsed} />
        <button
          type="button"
          onClick={onToggle}
          className="rounded-md p-1.5 text-muted-foreground hover:bg-surface-2 hover:text-foreground"
          aria-label={collapsed ? t("nav.expand") : t("nav.collapse")}
        >
          {collapsed ? <PanelLeftOpen className="size-4" /> : <PanelLeftClose className="size-4" />}
        </button>
      </div>
    </aside>
  );
}
