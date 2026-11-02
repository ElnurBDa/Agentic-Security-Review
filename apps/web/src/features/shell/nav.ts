import {
  BookOpenCheck,
  Boxes,
  GitBranchPlus,
  Inbox,
  LayoutDashboard,
  ListChecks,
  type LucideIcon,
  Network,
  Plug,
  Route,
  Settings,
} from "lucide-react";
import type { en } from "@/shared/i18n/en";

type NavKey = keyof typeof en.nav;
export interface NavItem {
  to: string;
  label: NavKey;
  icon: LucideIcon;
  badge?: "review" | "runs";
  exact?: boolean;
}
export interface NavGroup {
  label: NavKey;
  items: NavItem[];
}

/** The information architecture — adding a page = one entry here + one route file. */
export const NAV: NavGroup[] = [
  { label: "overview", items: [{ to: "/", label: "dashboard", icon: LayoutDashboard, exact: true }] },
  {
    label: "triage",
    items: [
      { to: "/hypotheses", label: "hypotheses", icon: Boxes },
      { to: "/review", label: "review", icon: Inbox, badge: "review" },
    ],
  },
  {
    label: "validation",
    items: [
      { to: "/validation", label: "runs", icon: ListChecks, badge: "runs" },
      { to: "/validation/new", label: "newRun", icon: GitBranchPlus },
      { to: "/strategies", label: "studio", icon: Network },
      { to: "/playbooks", label: "playbooks", icon: Route },
    ],
  },
  { label: "integrations", items: [{ to: "/connectors", label: "connectors", icon: Plug }] },
  { label: "admin", items: [{ to: "/settings", label: "settings", icon: Settings }] },
];

export const DOCS_ICON = BookOpenCheck;
