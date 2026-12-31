"use client";

import Link from "next/link";
import { ActionName } from "@/components/action-name";
import { useConsole, useNow } from "@/components/console-data";
import { AwaitingYou } from "@/components/awaiting-you";
import { DecisionBadge } from "@/components/decision-badge";
import { EmptyNote, Page, PageHeader } from "@/components/page-header";
import { CountPill, Panel } from "@/components/panel";
import { timeAgo } from "@/lib/format";
import { reasonText } from "@/lib/reasons";

const ANSWERED = new Set(["approval_granted", "approval_denied", "approval_expired", "approval_abandoned"]);

export default function ApprovalsPage() {
  const { approvals, summary, requests, ready } = useConsole();
  const now = useNow();
  const wouldBlock = summary?.would_block ?? [];
  const answered = requests.filter((r) => ANSWERED.has(r.reason)).slice(0, 12);

  return (
    <Page>
      <PageHeader title="Approvals">
        Requests your policy holds for a person. The agent waits while you decide, and no answer counts as no.
      </PageHeader>

      <div className="grid grid-cols-1 items-start gap-4 lg:grid-cols-2">
        <Panel
          title={<>Waiting now <CountPill n={approvals.length} /></>}
          description="Approving lets this one request through. The next one asks again."
        >
          <AwaitingYou />
        </Panel>

        <div className="flex min-w-0 flex-col gap-4">
          <Panel title="Settled recently">
            {answered.length === 0 ? (
              <EmptyNote>{ready ? "No recent answers." : "Loading"}</EmptyNote>
            ) : (
              answered.map((r) => (
                <div key={r.id} className="border-border-soft flex flex-wrap items-center gap-x-3 gap-y-1.5 border-b px-[18px] py-2.5 last:border-b-0">
                  <div className="min-w-0 basis-full sm:flex-1 sm:basis-0">
                    <div className="truncate text-[13px]">
                      {r.agentId} <ActionName tool={r.tool} action={r.action} className="text-[12px]" />
                    </div>
                    <div className="text-muted-foreground mt-0.5 truncate font-mono text-[11.5px]" title={r.target}>
                      {r.target}
                    </div>
                  </div>
                  <DecisionBadge decision={r.decision}>{reasonText(r.reason).short}</DecisionBadge>
                  <span className="text-muted-foreground ml-auto w-8 shrink-0 text-right text-[12px] tabular-nums">
                    {timeAgo(r.ts, now)}
                  </span>
                </div>
              ))
            )}
          </Panel>

          {wouldBlock.length > 0 && (
            <Panel
              title="Shadow mode"
              description="Your policy would have stopped these. They went through because Grenz is only watching."
            >
              {wouldBlock.map((w) => (
                <Link
                  key={`${w.tool}-${w.action}-${w.decision}`}
                  href={`/requests?q=${encodeURIComponent(`${w.tool}:${w.action}`)}`}
                  className="border-border-soft hover:bg-muted/50 flex items-center gap-3 border-b px-[18px] py-2.5 text-[13px] last:border-b-0"
                >
                  <ActionName tool={w.tool} action={w.action} className="min-w-0 flex-1 truncate text-[12.5px]" />
                  <span className="text-muted-foreground shrink-0">
                    {w.decision === "deny" ? "would deny" : "would ask"}
                  </span>
                  <span className="w-8 shrink-0 text-right tabular-nums">{w.n}</span>
                </Link>
              ))}
            </Panel>
          )}
        </div>
      </div>
    </Page>
  );
}
