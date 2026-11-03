import { ShieldOff } from "lucide-react";
import { useTranslation } from "react-i18next";
import { useMeta } from "@/features/session/hooks";

/**
 * One concise line of environment truths the user must never miss: no auth, synthetic data,
 * mock execution. Only the facts that actually apply are listed; in a real deployment (token/oidc
 * auth, live data, paid providers) nothing shows.
 */
export function EnvironmentBanners() {
  const { t } = useTranslation();
  const { data: m } = useMeta();
  if (!m) return null;
  const dev = m.authMode === "dev";
  const parts = [
    dev ? t("banners.dev") : null,
    m.demoData ? t("banners.demo") : null,
    !m.capabilities.paidProviders ? t("banners.mock") : null,
  ].filter(Boolean) as string[];
  if (!parts.length) return null;
  const joined = parts.join(" · ");
  const text = joined.charAt(0).toUpperCase() + joined.slice(1);
  return (
    <div className="border-b border-border">
      <div
        className={`flex items-center gap-2 px-4 py-1.5 text-xs font-medium sm:px-6 ${
          dev ? "bg-primary text-primary-foreground" : "bg-surface-2 text-muted-foreground"
        }`}
      >
        <ShieldOff className="size-3.5 shrink-0" aria-hidden />
        <span className="truncate">{text}</span>
      </div>
    </div>
  );
}
