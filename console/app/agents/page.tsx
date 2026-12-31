"use client";

import Link from "next/link";
import { AlertTriangle } from "lucide-react";
import { useConsole } from "@/components/console-data";
import { DecisionBadge } from "@/components/decision-badge";
import { EmptyNote, Page, PageHeader } from "@/components/page-header";
import { Panel } from "@/components/panel";
import { duration, formatCount, percent, severityTone } from "@/lib/format";
import type { Severity, UpstreamExposure } from "@/lib/types";

const LEVEL: Record<Severity, string> = { low: "Low", elevated: "Elevated", high: "High" };

/** Below this many requests, "Low" would be a guess. */
const ENOUGH = 10;

export default function AgentsPage() {
  const { risk, blast, ready } = useConsole();
  const upstreams = blast?.upstreams ?? [];
  const delegations = blast?.delegations ?? [];

  return (
    <Page>
      <PageHeader title="Agents">
        How each agent has been behaving, and how far your policy lets it reach. To cut one off, go to{" "}
        <Link href="/access" className="text-primary font-medium hover:underline">
          Access
        </Link>
        .
      </PageHeader>

      <Panel title="Risk" description="How often each agent was refused in the last 15 minutes, and for how many different things.">
        {risk.length === 0 ? (
          <EmptyNote>{ready ? "No agent has made a request yet." : "Loading"}</EmptyNote>
        ) : (
          risk.map((a) => (
            <Link
              key={a.agent}
              href={`/requests?agent=${encodeURIComponent(a.agent)}&decision=deny`}
              className="border-border-soft hover:bg-muted/50 focus-visible:bg-muted/60 flex flex-wrap items-center gap-x-4 gap-y-1 border-b px-[18px] py-3 text-[13px] outline-none last:border-b-0"
            >
              <span className="min-w-[120px] font-medium">{a.agent}</span>
              <span className="w-[96px]">
                {a.level === "low" && a.total < ENOUGH ? (
                  <span className="text-muted-foreground whitespace-nowrap">{a.total === 0 ? "Quiet" : "Too few to say"}</span>
                ) : (
                  <DecisionBadge decision={severityTone(a.level)}>{LEVEL[a.level]}</DecisionBadge>
                )}
              </span>
              <span className="text-muted-foreground ml-auto tabular-nums">
                {a.total === 0
                  ? "no requests"
                  : `${formatCount(a.deny)} of ${formatCount(a.total)} refused (${percent(a.deny, a.total)})`}
              </span>
            </Link>
          ))
        )}
      </Panel>

      <Panel
        title="Reach"
        description={
          <>
            What your policy lets every agent do with each tool. Shell commands are under{" "}
            <Link href="/permissions" className="text-primary font-medium hover:underline">
              Permissions
            </Link>
            .
          </>
        }
        action={
          blast && (
            <DecisionBadge decision={severityTone(blast.severity)}>{LEVEL[blast.severity]} exposure</DecisionBadge>
          )
        }
      >
        {upstreams.length === 0 ? (
          <EmptyNote>{ready ? "No tools are connected yet." : "Loading"}</EmptyNote>
        ) : (
          upstreams.map((u) => <Reach key={u.upstream} u={u} />)
        )}
      </Panel>

      {delegations.length > 0 && (
        <Panel title="Lent out" description="Access one agent has passed to a sub-agent. Each ends on its own.">
          {delegations.map((d) => (
            <div
              key={d.id}
              className="border-border-soft flex flex-wrap items-baseline gap-x-4 gap-y-1 border-b px-[18px] py-3 text-[13px] last:border-b-0"
            >
              <span className="font-medium">{d.note || "Sub-agent"}</span>
              <span className="min-w-0 flex-1 font-mono text-[12px]">{d.actions.join(", ")}</span>
              <span className="text-muted-foreground tabular-nums">{duration(d.expiresInSeconds)} left</span>
              <span className="text-muted-foreground w-full font-mono text-[11.5px]">{d.id}</span>
            </div>
          ))}
        </Panel>
      )}
    </Page>
  );
}

function Reach({ u }: { u: UpstreamExposure }) {
  const raw = u.rawPatterns;
  return (
    <div className="border-border-soft border-b px-[18px] py-4 last:border-b-0">
      <h3 className="font-mono text-[13px] font-medium">{u.upstream}</h3>
      <dl className="mt-2.5 flex flex-col gap-2 text-[12.5px]">
        <Line label="On its own" tone="text-allow-foreground" actions={u.enumerable ? u.autoAllow : (raw?.allow ?? [])} />
        <Line
          label="If you agree"
          tone="text-held-foreground"
          actions={u.enumerable ? u.requiresApproval : (raw?.requireApproval ?? [])}
        />
      </dl>
      {u.broadGrants.map((bg) => (
        <p key={bg.pattern} className="text-deny-foreground mt-2.5 flex gap-2 text-[12.5px]">
          <AlertTriangle className="mt-0.5 size-3.5 shrink-0" />
          <span className="min-w-0">
            The rule <span className="font-mono">{bg.pattern}</span> also lets it do{" "}
            <span className="font-mono">{bg.matches.join(", ")}</span>.
          </span>
        </p>
      ))}
    </div>
  );
}

function Line({ label, tone, actions }: { label: string; tone: string; actions: readonly string[] }) {
  return (
    <div className="flex flex-col gap-x-4 gap-y-0.5 sm:flex-row">
      <dt className={`${tone} w-[92px] shrink-0 font-medium`}>{label}</dt>
      <dd className="min-w-0 flex-1 font-mono text-[12px] leading-relaxed">
        {actions.length === 0 ? <span className="text-muted-foreground font-sans">nothing</span> : actions.join(", ")}
      </dd>
    </div>
  );
}
