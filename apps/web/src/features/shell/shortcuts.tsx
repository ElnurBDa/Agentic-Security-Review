import { useTranslation } from "react-i18next";
import { Dialog, Kbd } from "@/shared/ui";

const ROWS: [string[], string][] = [
  [["⌘", "K"], "Search / command palette"],
  [["?"], "This help"],
  [["g", "then", "d"], "Dashboard"],
  [["g", "then", "h"], "Hypothesis Base"],
  [["g", "then", "r"], "Review queue"],
  [["g", "then", "v"], "Validation runs"],
  [["j", "/", "k"], "Next / previous item (lists, review)"],
  [["a"], "Approve (review)"],
  [["r"], "Reject (review)"],
  [["Esc"], "Close panel"],
];

export function ShortcutsDialog({ open, onOpenChange }: { open: boolean; onOpenChange(o: boolean): void }) {
  const { t } = useTranslation();
  return (
    <Dialog open={open} onOpenChange={onOpenChange} title={t("common.shortcuts")}>
      <dl className="grid grid-cols-[auto_1fr] items-center gap-x-4 gap-y-2 text-sm">
        {ROWS.map(([keys, label]) => (
          <div key={label} className="contents">
            <dt className="flex items-center gap-1">
              {keys.map((k, i) =>
                k === "then" || k === "/" ? (
                  <span key={i} className="text-xs text-subtle-foreground">
                    {k}
                  </span>
                ) : (
                  <Kbd key={i}>{k}</Kbd>
                ),
              )}
            </dt>
            <dd className="text-muted-foreground">{label}</dd>
          </div>
        ))}
      </dl>
    </Dialog>
  );
}
