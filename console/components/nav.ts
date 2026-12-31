import {
  FileText,
  Gauge,
  Inbox,
  LayoutGrid,
  List,
  Lock,
  Shield,
  ShieldCheck,
  Users,
  type LucideIcon,
} from "lucide-react";

export interface NavItem {
  readonly title: string;
  readonly href: string;
  readonly icon: LucideIcon;
}

/** The one list of screens. The sidebar, the header and the tab title all read
 *  it, so a screen cannot have two names. */
export const NAV: ReadonlyArray<{ readonly label: string; readonly items: readonly NavItem[] }> = [
  {
    label: "Watch",
    items: [
      { title: "Overview", href: "/", icon: LayoutGrid },
      { title: "Requests", href: "/requests", icon: List },
      { title: "Firewall", href: "/firewall", icon: Shield },
    ],
  },
  {
    label: "Act",
    items: [
      { title: "Approvals", href: "/approvals", icon: Inbox },
      { title: "Access", href: "/access", icon: Lock },
      { title: "Agents", href: "/agents", icon: Users },
    ],
  },
  {
    label: "Set up",
    items: [
      { title: "Permissions", href: "/permissions", icon: ShieldCheck },
      { title: "Rules", href: "/policy", icon: FileText },
      { title: "Budgets", href: "/budgets", icon: Gauge },
    ],
  },
];

export function titleOf(pathname: string): string {
  if (pathname === "/setup") return "Set up permissions";
  return NAV.flatMap((g) => g.items).find((i) => i.href === pathname)?.title ?? "Not found";
}
