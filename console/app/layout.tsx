import type { Metadata } from "next";
import type { ReactNode } from "react";
import "./globals.css";
import { Geist, Geist_Mono } from "next/font/google";
import { cn } from "@/lib/utils";
import { SidebarInset, SidebarProvider } from "@/components/ui/sidebar";
import { TooltipProvider } from "@/components/ui/tooltip";
import { AppSidebar } from "@/components/app-sidebar";
import { SiteHeader } from "@/components/site-header";
import { ConsoleDataProvider } from "@/components/console-data";
import { ProblemBanner } from "@/components/problem-banner";
import { PolicyProvider } from "@/components/use-policy";
import { THEME_INIT } from "@/components/theme-toggle";

const geist = Geist({ subsets: ["latin"], variable: "--font-sans" });
const geistMono = Geist_Mono({ subsets: ["latin"], variable: "--font-mono" });

export const metadata: Metadata = {
  title: "Grenz Console",
  description: "Live view of agent requests, decisions, and approvals.",
};

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en" className={cn("font-sans", geist.variable, geistMono.variable)} suppressHydrationWarning>
      <head>
        {/* Settles the theme before first paint; see components/theme-toggle.tsx. */}
        <script dangerouslySetInnerHTML={{ __html: THEME_INIT }} />
      </head>
      <body>
        <ConsoleDataProvider>
          <PolicyProvider>
          <TooltipProvider delayDuration={200}>
            <SidebarProvider>
              <AppSidebar />
              <SidebarInset className="min-w-0">
                <SiteHeader />
                <ProblemBanner />
                {children}
              </SidebarInset>
            </SidebarProvider>
          </TooltipProvider>
          </PolicyProvider>
        </ConsoleDataProvider>
      </body>
    </html>
  );
}
