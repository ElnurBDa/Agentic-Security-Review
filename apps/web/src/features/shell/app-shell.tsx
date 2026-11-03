import { useQuery } from "@tanstack/react-query";
import { Link, useNavigate } from "@tanstack/react-router";
import { Loader2, Menu as MenuIcon, Moon, Search, Sun } from "lucide-react";
import { type ReactNode, useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { dashboardOverview } from "@/features/dashboard/queries";
import { useHotkey } from "@/shared/lib/hooks";
import { readPref, writePref } from "@/shared/lib/storage";
import { useTheme } from "@/shared/theme/theme";
import { Button, Kbd, Sheet, Tip } from "@/shared/ui";
import { EnvironmentBanners } from "./banners";
import { CommandPalette } from "./command-palette";
import { Logo } from "./logo";
import { ShortcutsDialog } from "./shortcuts";
import { Sidebar, SidebarNav } from "./sidebar";
import { UserMenu } from "./user-menu";

/** "g then x" navigation chords. */
function useChords(navigate: (to: string) => void) {
  const armed = useRef<number | null>(null);
  useEffect(() => {
    const map: Record<string, string> = { d: "/", h: "/hypotheses", r: "/review", v: "/validation", s: "/strategies", c: "/connectors" };
    const onKey = (e: KeyboardEvent) => {
      const el = e.target as HTMLElement | null;
      if ((el && (el.isContentEditable || ["INPUT", "TEXTAREA", "SELECT"].includes(el.tagName))) || e.metaKey || e.ctrlKey || e.altKey)
        return;
      if (e.key === "g") {
        armed.current = Date.now();
        return;
      }
      if (armed.current && Date.now() - armed.current < 1200 && map[e.key]) {
        e.preventDefault();
        navigate(map[e.key]!);
      }
      armed.current = null;
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [navigate]);
}

export function AppShell({ children }: { children: ReactNode }) {
  const { t } = useTranslation();
  const navigate = useNavigate();
  const { resolved, toggle } = useTheme();
  const [collapsed, setCollapsed] = useState(() => readPref("sidebar.collapsed", false));
  const [mobileNav, setMobileNav] = useState(false);
  const [palette, setPalette] = useState(false);
  const [help, setHelp] = useState(false);
  const { data: ov } = useQuery(dashboardOverview);
  useHotkey("mod+k", () => setPalette((o) => !o));
  useHotkey("shift+?", () => setHelp(true));
  useChords((to) => void navigate({ to }));
  const activeRuns = ov?.runs.active ?? 0;

  return (
    <div className="flex min-h-dvh">
      <a
        href="#main"
        className="sr-only focus:not-sr-only focus:fixed focus:top-2 focus:left-2 focus:z-[70] focus:rounded-md focus:bg-primary focus:px-3 focus:py-2 focus:text-primary-foreground"
      >
        Skip to content
      </a>
      <Sidebar
        collapsed={collapsed}
        onToggle={() => {
          setCollapsed((c) => {
            writePref("sidebar.collapsed", !c);
            return !c;
          });
        }}
      />
      <div className="flex min-w-0 flex-1 flex-col">
        <EnvironmentBanners />
        <header className="sticky top-0 z-30 flex h-14 items-center gap-2 border-b border-border bg-background/85 px-3 backdrop-blur-md sm:px-6">
          <Button variant="ghost" size="icon" className="lg:hidden" aria-label={t("nav.openMenu")} onClick={() => setMobileNav(true)}>
            <MenuIcon />
          </Button>
          <Link to="/" className="lg:hidden" aria-label="Agentic Security Review">
            <Logo withText={false} />
          </Link>
          <button
            type="button"
            onClick={() => setPalette(true)}
            className="ml-1 flex h-9 w-full max-w-md items-center gap-2 rounded-lg border border-border bg-surface px-3 text-sm text-subtle-foreground transition-colors hover:border-border-strong lg:ml-0"
          >
            <Search className="size-4" />
            <span className="truncate">{t("common.searchPlaceholder")}</span>
            <Kbd className="ml-auto hidden sm:inline-flex">⌘K</Kbd>
          </button>
          <div className="ml-auto flex items-center gap-1">
            {activeRuns ? (
              <Tip content={t("dashboard.kpi.activeRuns")}>
                <Link
                  to="/validation"
                  className="hidden items-center gap-1.5 rounded-full border border-primary/25 bg-primary-soft px-2.5 py-1 text-xs font-medium text-primary-soft-foreground sm:inline-flex"
                >
                  <Loader2 className="size-3.5 animate-spin" />
                  {activeRuns}
                </Link>
              </Tip>
            ) : null}
            <Tip content={t("common.theme.toggle")}>
              <Button variant="ghost" size="icon" onClick={toggle} aria-label={t("common.theme.toggle")}>
                {resolved === "dark" ? <Sun /> : <Moon />}
              </Button>
            </Tip>
            <UserMenu onShortcuts={() => setHelp(true)} />
          </div>
        </header>
        <main id="main" className="mx-auto w-full max-w-[1600px] flex-1 px-4 py-6 sm:px-6 lg:px-8">
          {children}
        </main>
      </div>
      <Sheet open={mobileNav} onOpenChange={setMobileNav} side="left" title={<Logo />}>
        <div className="p-3">
          <SidebarNav onNavigate={() => setMobileNav(false)} />
        </div>
      </Sheet>
      <CommandPalette open={palette} onOpenChange={setPalette} />
      <ShortcutsDialog open={help} onOpenChange={setHelp} />
    </div>
  );
}
