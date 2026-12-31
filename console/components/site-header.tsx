"use client";

import { useEffect } from "react";
import { usePathname } from "next/navigation";
import { useConsole } from "@/components/console-data";
import { titleOf } from "@/components/nav";
import { ThemeToggle } from "@/components/theme-toggle";
import { Separator } from "@/components/ui/separator";
import { SidebarTrigger } from "@/components/ui/sidebar";
import { cn } from "@/lib/utils";

export function SiteHeader() {
  const pathname = usePathname();
  const { problem, ready, approvals } = useConsole();
  const title = titleOf(pathname);
  const waiting = approvals.length;

  // An approval has five minutes on it and this is usually a background tab.
  useEffect(() => {
    document.title = `${waiting > 0 ? `(${waiting}) ` : ""}${title} · Grenz`;
  }, [title, waiting]);

  return (
    <header className="bg-background sticky top-0 z-20 flex h-[57px] shrink-0 items-center gap-2.5 border-b px-4 sm:px-6">
      <SidebarTrigger className="-ml-1.5" />
      <Separator orientation="vertical" className="!h-4 !self-center" />
      <span className="truncate text-[13.5px] font-medium">{title}</span>

      <div className="ml-auto flex items-center gap-2">
        <span
          role="status"
          className={cn(
            "inline-flex h-[30px] items-center gap-2 px-1.5 text-[12.5px] font-medium",
            problem ? "text-deny-foreground" : "text-muted-foreground",
          )}
        >
          <span
            className={cn(
              "size-1.5 rounded-full",
              problem ? "bg-deny" : ready ? "bg-allow" : "bg-muted-foreground/50",
            )}
          />
          {problem ? "Disconnected" : ready ? "Live" : "Connecting"}
        </span>
        <ThemeToggle />
      </div>
    </header>
  );
}
