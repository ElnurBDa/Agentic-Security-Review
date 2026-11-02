import { FlaskConical, ShieldOff, TestTube2 } from "lucide-react";
import { useTranslation } from "react-i18next";
import { useMeta } from "@/features/session/hooks";

/** Environment truths the user must never miss: no auth, synthetic data, mock execution. */
export function EnvironmentBanners() {
  const { t } = useTranslation();
  const { data: m } = useMeta();
  if (!m) return null;
  const items = [
    m.authMode === "dev" ? { key: "dev", icon: ShieldOff, text: t("banners.dev"), cls: "bg-primary text-primary-foreground" } : null,
    m.demoData ? { key: "demo", icon: TestTube2, text: t("banners.demo"), cls: "bg-surface-2 text-muted-foreground" } : null,
    !m.capabilities.paidProviders
      ? { key: "mock", icon: FlaskConical, text: t("banners.mock"), cls: "bg-surface-2 text-muted-foreground" }
      : null,
  ].filter(Boolean) as { key: string; icon: typeof ShieldOff; text: string; cls: string }[];
  if (!items.length) return null;
  return (
    <div className="border-b border-border">
      {items.map((b) => (
        <div key={b.key} className={`flex items-center gap-2 px-4 py-1.5 text-xs font-medium sm:px-6 ${b.cls}`}>
          <b.icon className="size-3.5 shrink-0" aria-hidden />
          <span className="truncate">{b.text}</span>
        </div>
      ))}
    </div>
  );
}
