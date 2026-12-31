"use client";

import { useState } from "react";
import { Card } from "@/components/ui/card";
import { useConsole } from "@/components/console-data";
import { FirewallRows, KINDS } from "@/components/firewall-activity";
import { Page, PageHeader } from "@/components/page-header";
import { formatCount } from "@/lib/format";
import type { DefenseKind } from "@/lib/types";
import { cn } from "@/lib/utils";

export default function FirewallPage() {
  const { firewall } = useConsole();
  const [kind, setKind] = useState<DefenseKind | null>(null);

  const { events, totals } = firewall;
  const present = (Object.keys(KINDS) as DefenseKind[]).filter((k) => totals[k]);
  const active = kind && totals[kind] ? kind : null;
  const shown = active ? events.filter((e) => e.defense.kind === active) : events;
  const all = present.reduce((sum, k) => sum + (totals[k] ?? 0), 0);

  return (
    <Page>
      <PageHeader title="Firewall">What Grenz stopped in the last 24 hours, and which defense stopped it.</PageHeader>

      {present.length > 1 && (
        <div role="group" aria-label="Show only" className="flex flex-wrap gap-1.5">
          <Chip active={active === null} onClick={() => setKind(null)}>
            All <span className="text-muted-foreground tabular-nums">{formatCount(all)}</span>
          </Chip>
          {present.map((k) => (
            <Chip key={k} active={active === k} onClick={() => setKind(active === k ? null : k)}>
              <span className={cn("size-1.5 rounded-full", KINDS[k].dot)} />
              {KINDS[k].label}
              <span className="text-muted-foreground tabular-nums">{formatCount(totals[k] ?? 0)}</span>
            </Chip>
          ))}
        </div>
      )}

      <Card className="min-w-0 gap-0 overflow-hidden py-0">
        <FirewallRows events={shown} detailed />
      </Card>
    </Page>
  );
}

function Chip({ active, onClick, children }: { active: boolean; onClick: () => void; children: React.ReactNode }) {
  return (
    <button
      type="button"
      aria-pressed={active}
      onClick={onClick}
      className={cn(
        "focus-visible:ring-ring/50 inline-flex h-[30px] items-center gap-1.5 rounded-full border px-3 text-[12.5px] outline-none transition-colors focus-visible:ring-3",
        active ? "bg-accent text-accent-foreground font-medium" : "text-muted-foreground hover:text-foreground",
      )}
    >
      {children}
    </button>
  );
}
