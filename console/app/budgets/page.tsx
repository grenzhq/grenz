"use client";

import { useConsole } from "@/components/console-data";
import { EmptyNote, Page, PageHeader } from "@/components/page-header";
import { Panel } from "@/components/panel";
import { formatCount } from "@/lib/format";
import { cn } from "@/lib/utils";

function Meter({ label, spent, limit, note }: { label: string; spent: number; limit: number; note?: string }) {
  const share = limit > 0 ? Math.min(1, spent / limit) : 1;
  return (
    <div>
      <div className="flex items-baseline gap-2 text-[13px]">
        <span>{label}</span>
        {note && <span className="text-muted-foreground text-[12px]">{note}</span>}
        <span className={cn("ml-auto tabular-nums", share >= 1 && "text-deny-foreground font-medium")}>
          {formatCount(spent)} <span className="text-muted-foreground">of {formatCount(limit)}</span>
        </span>
      </div>
      <div className="bg-muted mt-1.5 h-1.5 overflow-hidden rounded-full">
        <div
          className={cn(
            "h-full origin-left rounded-full transition-transform duration-500 motion-reduce:transition-none",
            share >= 1 ? "bg-deny" : share >= 0.8 ? "bg-held" : "bg-primary",
          )}
          style={{ transform: `scaleX(${share})` }}
        />
      </div>
    </div>
  );
}

export default function BudgetsPage() {
  const { budgets, ready } = useConsole();
  const capped = budgets.filter((b) => b.limit !== null || b.upstreams.length > 0);

  return (
    <Page>
      <PageHeader title="Budgets">
        How much each agent may do in an hour. When a budget runs out, the next request is refused until older ones
        drop out of the hour. Change the numbers under <code className="font-mono text-[12.5px]">budget</code> in
        policy.yaml.
      </PageHeader>

      {capped.length === 0 ? (
        <Panel title="Agents">
          <EmptyNote>{ready ? "No budgets are set, so nothing is capped." : "Loading"}</EmptyNote>
        </Panel>
      ) : (
        <div className="grid grid-cols-1 items-start gap-4 md:grid-cols-2 2xl:grid-cols-3">
          {capped.map((b) => (
            <Panel key={b.agent} title={b.agent}>
              <div className="flex flex-col gap-4 px-[18px] py-4">
                {b.limit !== null && (
                  <Meter label="Everything" spent={b.spent} limit={b.limit} note={b.override ? "its own limit" : undefined} />
                )}
                {b.upstreams.map((u) => (
                  <Meter key={u.upstream} label={u.upstream} spent={u.spent} limit={u.limit} />
                ))}
              </div>
            </Panel>
          ))}
        </div>
      )}
    </Page>
  );
}
