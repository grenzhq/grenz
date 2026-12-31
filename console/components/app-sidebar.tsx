"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { Shield } from "lucide-react";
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
import { NAV } from "@/components/nav";
import { version } from "../package.json";

export function AppSidebar() {
  const pathname = usePathname();
  const { approvals } = useConsole();
  const { isMobile, setOpenMobile } = useSidebar();

  return (
    <Sidebar collapsible="icon" className="border-r">
      <SidebarHeader className="h-[57px] justify-center border-b px-4">
        <Link href="/" className="flex items-center gap-2.5 overflow-hidden">
          <span className="bg-primary text-primary-foreground flex size-6 shrink-0 items-center justify-center rounded-md">
            <Shield className="size-3.5" />
          </span>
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
