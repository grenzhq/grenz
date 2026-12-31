"use client";

import { useState } from "react";
import { Card } from "@/components/ui/card";
import { useConsole } from "@/components/console-data";
import { FirewallRows, KINDS } from "@/components/firewall-activity";
import { Page, PageHeader } from "@/components/page-header";
import type { DefenseKind, FirewallEvent } from "@/lib/types";
import { cn } from "@/lib/utils";

/** The same agent refused the same thing for the same reason is one row with a
 *  count, wherever it falls in the feed. An agent that retries all afternoon
 *  should not push everything else off the page. */
function grouped(events: readonly FirewallEvent[]): FirewallEvent[] {
  const rows = new Map<string, FirewallEvent>();
  for (const e of events) {
    const key = JSON.stringify([e.agentId, e.tool, e.action, e.target, e.reason, e.shadow]);
    const held = rows.get(key);
    rows.set(key, held ? { ...held, occurrences: held.occurrences + e.occurrences } : e);
  }
  return [...rows.values()];
}

export default function FirewallPage() {
  const { firewall } = useConsole();
  const [kind, setKind] = useState<DefenseKind | null>(null);

  const counts = new Map<DefenseKind, number>();
  for (const e of firewall) counts.set(e.defense.kind, (counts.get(e.defense.kind) ?? 0) + e.occurrences);
  const present = (Object.keys(KINDS) as DefenseKind[]).filter((k) => counts.has(k));
  const active = kind && counts.has(kind) ? kind : null;
  const shown = grouped(active ? firewall.filter((e) => e.defense.kind === active) : firewall);

  return (
    <Page>
      <PageHeader title="Firewall">What Grenz stopped most recently, and which defense stopped it.</PageHeader>

      {present.length > 1 && (
        <div role="group" aria-label="Show only" className="flex flex-wrap gap-1.5">
          <Chip active={active === null} onClick={() => setKind(null)}>
            All
          </Chip>
          {present.map((k) => (
            <Chip key={k} active={active === k} onClick={() => setKind(active === k ? null : k)}>
              <span className={cn("size-1.5 rounded-full", KINDS[k].dot)} />
              {KINDS[k].label}
              <span className="text-muted-foreground tabular-nums">{counts.get(k)}</span>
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
