import { useQueryClient } from "@tanstack/react-query";
import { useNavigate } from "@tanstack/react-router";
import { BookOpenCheck, Keyboard, LogOut, Monitor, Moon, Sun, UserRound } from "lucide-react";
import { useTranslation } from "react-i18next";
import { useMeta } from "@/features/session/hooks";
import { api } from "@/shared/api/client";
import { useTheme } from "@/shared/theme/theme";
import { Button, Menu, MenuContent, MenuItem, MenuLabel, MenuSeparator, MenuTrigger } from "@/shared/ui";

export function UserMenu({ onShortcuts }: { onShortcuts(): void }) {
  const { t } = useTranslation();
  const { data: m } = useMeta();
  const { pref, setPref } = useTheme();
  const qc = useQueryClient();
  const navigate = useNavigate();
  const initials = (m?.principal.name ?? "?")
    .split(/[\s@._-]+/)
    .filter(Boolean)
    .slice(0, 2)
    .map((s) => s[0]!.toUpperCase())
    .join("");
  return (
    <Menu>
      <MenuTrigger asChild>
        <Button variant="ghost" size="icon" aria-label={t("common.signedInAs")} className="rounded-full">
          <span className="grid size-8 place-items-center rounded-full bg-primary-soft text-xs font-semibold text-primary-soft-foreground">
            {initials || <UserRound />}
          </span>
        </Button>
      </MenuTrigger>
      <MenuContent className="w-64">
        <MenuLabel>
          <div className="text-[11px]">{t("common.signedInAs")}</div>
          <div className="truncate text-sm font-medium text-foreground">{m?.principal.name}</div>
          <div className="mt-0.5 truncate text-[11px]">{m?.principal.roles.join(" · ")}</div>
        </MenuLabel>
        <MenuSeparator />
        <MenuItem onSelect={() => setPref("light")} aria-checked={pref === "light"}>
          <Sun />
          {t("common.theme.light")}
          {pref === "light" ? " ✓" : ""}
        </MenuItem>
        <MenuItem onSelect={() => setPref("dark")}>
          <Moon />
          {t("common.theme.dark")}
          {pref === "dark" ? " ✓" : ""}
        </MenuItem>
        <MenuItem onSelect={() => setPref("system")}>
          <Monitor />
          {t("common.theme.system")}
          {pref === "system" ? " ✓" : ""}
        </MenuItem>
        <MenuSeparator />
        <MenuItem onSelect={onShortcuts}>
          <Keyboard />
          {t("common.shortcuts")}
        </MenuItem>
        <MenuItem onSelect={() => window.open("/swagger", "_blank", "noopener")}>
          <BookOpenCheck />
          {t("common.docs")}
        </MenuItem>
        {m?.authMode !== "dev" ? (
          <>
            <MenuSeparator />
            <MenuItem
              onSelect={async () => {
                await api.auth.logout.post();
                qc.clear();
                void navigate({ to: "/login" });
              }}
            >
              <LogOut />
              {t("common.signOut")}
            </MenuItem>
          </>
        ) : null}
      </MenuContent>
    </Menu>
  );
}
