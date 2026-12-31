"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { AwaitingYou } from "@/components/awaiting-you";
import { useConsole, useNow } from "@/components/console-data";
import { DecisionMix } from "@/components/decision-mix";
import { FirewallRows } from "@/components/firewall-activity";
import { Page, PageHeader } from "@/components/page-header";
import { CountPill, Panel } from "@/components/panel";
import { RequestsTable } from "@/components/requests-table";
import { Stat, StatRow } from "@/components/stat-row";
import { useSteadyRows } from "@/components/use-steady-rows";
import { ThroughputChart } from "@/components/throughput-chart";
import { countdown, formatCount, percent } from "@/lib/format";
import { cn } from "@/lib/utils";

const RECENT_ROWS = 14;

export default function OverviewPage() {
  const router = useRouter();
  const { summary, requests, approvals, firewall, ready } = useConsole();
  const recent = useSteadyRows(requests);
  const waiting = ready && approvals.length > 0;

  return (
    <Page>
      <PageHeader title="Overview">What your agents asked for in the last 24 hours, and what they got.</PageHeader>

      <StatRow>
        <Stat
          label="Requests"
          href="/requests"
          value={summary && formatCount(summary.total)}
          footer="in the last 24 hours"
        />
        <Stat
          label="Allowed"
          href="/requests?decision=allow"
          value={summary && formatCount(summary.allow)}
          footer={summary && `${percent(summary.allow, summary.total)} of requests`}
        />
        <Stat
          label="Denied"
          href="/requests?decision=deny"
          value={summary && formatCount(summary.deny)}
          footer={summary && `${percent(summary.deny, summary.total)} of requests`}
        />
        <Stat
          label="Waiting for you"
          href="/approvals"
          value={ready ? approvals.length : null}
          valueClassName={waiting ? "text-held-foreground" : undefined}
          footer={waiting ? <NextExpiry /> : "nothing to answer"}
        />
      </StatRow>

      {/* On a phone the queue comes first: it is the one thing here with a clock on it. */}
      <div className="grid grid-cols-1 items-start gap-4 xl:grid-cols-[minmax(0,2fr)_minmax(0,1fr)]">
        <div className="contents xl:flex xl:min-w-0 xl:flex-col xl:gap-4">
          <Panel title="Requests per hour" className="order-2">
            <div className="px-[18px] pt-4 pb-4">
              <ThroughputChart hourly={summary?.hourly} />
            </div>
          </Panel>
          <Panel title="Recent requests" action={<MoreLink href="/requests">View all</MoreLink>} className="order-3">
            <div {...recent.pointer}>
              <RequestsTable
                rows={recent.rows.slice(0, RECENT_ROWS)}
                onSelect={(r) => router.push(`/requests?id=${r.id}`)}
                emptyMessage="No requests yet. This fills in as your agents work."
              />
            </div>
          </Panel>
        </div>

        <div className="contents xl:flex xl:min-w-0 xl:flex-col xl:gap-4">
          <Panel
            title={<>Waiting for you <CountPill n={approvals.length} /></>}
            className={cn("order-1", waiting && "border-held/40")}
          >
            <AwaitingYou limit={2} />
          </Panel>
          <Panel title="How it was decided" className="order-4">
            <div className="px-[18px] pb-2">
              <DecisionMix summary={summary} />
            </div>
          </Panel>
          <Panel title="Recently stopped" action={<MoreLink href="/firewall">View all</MoreLink>} className="order-5">
            <FirewallRows events={firewall.events.slice(0, 4)} />
          </Panel>
        </div>
      </div>
    </Page>
  );
}

function MoreLink({ href, children }: { href: string; children: React.ReactNode }) {
  return (
    <Link href={href} className="text-primary text-[12.5px] font-medium hover:underline">
      {children}
    </Link>
  );
}

function NextExpiry() {
  const { approvals } = useConsole();
  const now = useNow();
  const soonest = Math.min(...approvals.map((a) => a.expiresAt));
  return (
    <>
      next expires in{" "}
      <span className="text-held-foreground font-medium tabular-nums">{countdown(soonest, now)}</span>
    </>
  );
}
