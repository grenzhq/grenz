"use client";

import Link from "next/link";
import { ShieldCheck } from "lucide-react";
import { Skeleton } from "@/components/ui/skeleton";
import { ActionName } from "@/components/action-name";
import { useConsole, useNow } from "@/components/console-data";
import { timeAgo } from "@/lib/format";
import { reasonText } from "@/lib/reasons";
import type { DefenseKind, FirewallEvent } from "@/lib/types";
import { cn } from "@/lib/utils";

/** Each defense gets a colour by what it caught, not by severity — an operator
 *  learns the palette faster than a severity scale. */
export const KINDS: Record<DefenseKind, { label: string; dot: string }> = {
  trap: { label: "Traps", dot: "bg-tripwire" },
  trifecta: { label: "Risky sequences", dot: "bg-tripwire" },
  exfil: { label: "Data leaving", dot: "bg-held" },
  identity: { label: "Identity", dot: "bg-chart-4" },
  gate: { label: "Timing", dot: "bg-chart-4" },
  rate: { label: "Limits", dot: "bg-chart-5" },
  policy: { label: "Policy", dot: "bg-deny" },
};

/** The rows of the feed. `detailed` adds what the defense means and lays the
 *  row out for a full-width page. */
export function FirewallRows({ events, detailed = false }: { events: FirewallEvent[]; detailed?: boolean }) {
  const { freshIds, ready } = useConsole();
  const now = useNow();

  if (!ready) {
    return (
      <div className="flex flex-col gap-4 px-[18px] py-4">
        {Array.from({ length: 4 }, (_, i) => (
          <Skeleton key={i} className="h-8 w-full" />
        ))}
      </div>
    );
  }

  if (events.length === 0) {
    return (
      <div className="flex flex-1 flex-col items-center justify-center gap-2 px-5 py-9 text-center">
        <ShieldCheck className="text-muted-foreground/60 size-5" />
        <div className="text-[13px] font-medium">Nothing has been stopped.</div>
        <p className="text-muted-foreground max-w-[34ch] text-[12.5px]">
          When Grenz refuses a request, what stopped it shows up here.
        </p>
      </div>
    );
  }

  return (
    <div className="flex flex-col">
      {events.map((e) => (
        <Link
          key={e.id}
          href={`/requests?q=${encodeURIComponent(`${e.tool}:${e.action}`)}&decision=${e.decision}`}
          className={cn(
            "border-border-soft hover:bg-muted/50 focus-visible:bg-muted/60 flex gap-3 border-b px-[18px] py-3 outline-none transition-colors duration-700 last:border-b-0",
            freshIds.has(e.id) && "bg-accent duration-0",
          )}
        >
          <span className={cn("mt-[7px] size-1.5 shrink-0 rounded-full", KINDS[e.defense.kind].dot)} />
          <div className={cn("min-w-0 flex-1", detailed && "lg:grid lg:grid-cols-[minmax(0,1fr)_minmax(0,1.1fr)] lg:gap-x-6")}>
            <div className="min-w-0">
              <div className="flex items-baseline gap-1.5 text-[13px]">
                <span className="truncate font-medium">{reasonText(e.defense.code).short}</span>
                {e.occurrences > 1 && (
                  <span className="text-muted-foreground tabular-nums">&times;{e.occurrences}</span>
                )}
                {e.shadow && <span className="text-held-foreground text-[11.5px]">not enforced (shadow)</span>}
              </div>
              {detailed && <p className="text-muted-foreground mt-0.5 text-[12.5px]">{reasonText(e.defense.code).long}</p>}
            </div>
            <div className={cn("text-muted-foreground mt-0.5 min-w-0 text-[12px]", detailed && "lg:mt-0")}>
              <div className="truncate">
                {e.agentId === "-" ? "unknown caller" : e.agentId}{" "}
                <ActionName tool={e.tool} action={e.action} className="text-foreground/80 text-[11.5px]" />
              </div>
              {detailed && e.target && (
                <div className="mt-0.5 truncate font-mono text-[11.5px]" title={e.target}>
                  {e.target}
                </div>
              )}
            </div>
          </div>
          <span className="text-muted-foreground w-8 shrink-0 pt-0.5 text-right text-[12px] tabular-nums">{timeAgo(e.ts, now)}</span>
        </Link>
      ))}
    </div>
  );
}
