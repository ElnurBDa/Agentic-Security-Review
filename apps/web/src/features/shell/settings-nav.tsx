import { Link } from "@tanstack/react-router";
import { useTranslation } from "react-i18next";

const ITEMS = [
  ["/settings/disposition", "disposition"],
  ["/settings/models", "models"],
  ["/settings/access", "access"],
] as const;

export function SettingsNav() {
  const { t } = useTranslation();
  return (
    <nav aria-label={t("settings.title")} className="flex gap-1 overflow-x-auto border-b border-border">
      {ITEMS.map(([to, k]) => (
        <Link
          key={to}
          to={to}
          className="-mb-px border-b-2 border-transparent px-3 py-2 text-[13px] font-medium text-muted-foreground hover:text-foreground"
          activeProps={{ className: "!border-primary !text-foreground" }}
        >
          {t(`settings.${k}`)}
        </Link>
      ))}
    </nav>
  );
}
