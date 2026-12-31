"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import {
  Sidebar,
  SidebarContent,
  SidebarGroup,
  SidebarGroupContent,
  SidebarGroupLabel,
  SidebarHeader,
  SidebarMenu,
  SidebarMenuBadge,
  SidebarMenuButton,
  SidebarMenuItem,
  useSidebar,
} from "@/components/ui/sidebar";
import { useConsole } from "@/components/console-data";
import { usePolicy } from "@/components/use-policy";
import { NAV } from "@/components/nav";
import { version } from "../package.json";

const EDITS_POLICY = new Set(["/permissions", "/policy"]);

export function AppSidebar() {
  const pathname = usePathname();
  const { approvals } = useConsole();
  const { dirty } = usePolicy();
  const { isMobile, setOpenMobile } = useSidebar();

  return (
    <Sidebar collapsible="icon" className="border-r">
      <SidebarHeader className="h-[57px] justify-center border-b px-4 group-data-[collapsible=icon]:px-3">
        <Link href="/" className="flex items-center gap-2.5 overflow-hidden">
          <Mark />
          <span className="truncate text-[15px] font-semibold tracking-tight">grenz</span>
          <span className="text-muted-foreground ml-auto font-mono text-[11px]">{version}</span>
        </Link>
      </SidebarHeader>

      <SidebarContent className="gap-5 px-1 py-4">
        {NAV.map((group) => (
          <SidebarGroup key={group.label} className="py-0">
            <SidebarGroupLabel className="text-muted-foreground h-auto pb-1.5 text-xs font-medium">
              {group.label}
            </SidebarGroupLabel>
            <SidebarGroupContent>
              <SidebarMenu>
                {group.items.map((item) => {
                  const active = pathname === item.href;
                  const pending = item.href === "/approvals" ? approvals.length : 0;
                  return (
                    <SidebarMenuItem key={item.href}>
                      <SidebarMenuButton asChild isActive={active} tooltip={item.title}>
                        <Link href={item.href} onClick={() => isMobile && setOpenMobile(false)}>
                          <item.icon className="size-4" />
                          <span>{item.title}</span>
                        </Link>
                      </SidebarMenuButton>
                      {pending > 0 && (
                        <SidebarMenuBadge className="border-held/30 bg-held/15 text-held-foreground rounded-full border text-[11px] font-semibold">
                          {pending}
                        </SidebarMenuBadge>
                      )}
                      {/* The count has no room beside an icon, so it becomes a dot on it. */}
                      {pending > 0 && (
                        <span className="bg-held ring-sidebar pointer-events-none absolute top-1 right-1 hidden size-2 rounded-full ring-2 group-data-[collapsible=icon]:block" />
                      )}
                      {dirty && EDITS_POLICY.has(item.href) && (
                        <span className="text-held-foreground pointer-events-none absolute top-1/2 right-2.5 -translate-y-1/2 text-[11.5px] group-data-[collapsible=icon]:hidden">
                          unsaved
                        </span>
                      )}
                    </SidebarMenuItem>
                  );
                })}
              </SidebarMenu>
            </SidebarGroupContent>
          </SidebarGroup>
        ))}
      </SidebarContent>
    </Sidebar>
  );
}

function Mark() {
  return (
    <svg viewBox="0 0 16 16" aria-hidden="true" className="text-foreground size-[22px] shrink-0 fill-current">
      <path
        fillRule="evenodd"
        d="M4.9 1.5 L11.1 1.5 Q14.5 1.5 14.5 4.9 L14.5 11.1 Q14.5 14.5 11.1 14.5 L4.9 14.5 Q1.5 14.5 1.5 11.1 L1.5 4.9 Q1.5 1.5 4.9 1.5 Z M6.4 0 L6.4 6.4 L8.4 6.4 L8.4 16 L9.6 16 L9.6 7.6 L7.6 7.6 L7.6 0 Z"
      />
    </svg>
  );
}
