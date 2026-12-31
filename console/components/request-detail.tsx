"use client";

import Link from "next/link";
import { ListFilter, X } from "lucide-react";
import { Button } from "@/components/ui/button";
import { ActionName } from "@/components/action-name";
import { DecisionBadge } from "@/components/decision-badge";
import { describeRequest } from "@/lib/actions";
import { reasonText } from "@/lib/reasons";
import type { RequestRow } from "@/lib/types";

function Field({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex gap-3">
      <dt className="text-muted-foreground w-[84px] shrink-0">{label}</dt>
      <dd className="min-w-0 flex-1 break-words">{children}</dd>
    </div>
  );
}

function outcome(req: RequestRow): string {
  if (!req.forwarded) return req.tool === "bash" && req.decision === "allow" ? "Left to the agent to run" : "Never left the proxy";
  return req.status === null ? "Sent on" : `Sent on, and the tool answered ${req.status}`;
}

/**
 * One decision in full, plus the things you'd actually do about it: find the
 * others like it, change the rule, or act on the agent.
 */
export function RequestDetail({
  req,
  onClose,
  onFilter,
}: {
  req: RequestRow | null;
  onClose: () => void;
  onFilter: (query: string) => void;
}) {
  if (!req) return null;

  const when = new Date(req.ts).toLocaleString([], { dateStyle: "medium", timeStyle: "medium" });

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <div className="flex items-center gap-2.5 border-b px-[18px] py-3">
        <DecisionBadge decision={req.decision} />
        {req.shadow && <span className="text-held-foreground text-[12px]">not enforced (shadow mode)</span>}
        <Button variant="ghost" size="icon-sm" className="-mr-1.5 ml-auto shrink-0" onClick={onClose} aria-label="Close">
          <X className="size-3.5" />
        </Button>
      </div>

      <div className="min-h-0 flex-1 overflow-auto">
        <div className="border-border-soft border-b px-[18px] py-4">
          <p className="text-[14px] leading-snug">
            <span className="font-semibold">{req.agentId === "-" ? "An unknown caller" : req.agentId}</span>
            {req.action === "-" ? " made a request" : ` tried to ${describeRequest(req.action, req.target, req.method).phrase}`}
          </p>
          <pre className="bg-card-inset mt-3 rounded-md border px-3 py-2.5 font-mono text-[12px] leading-relaxed break-all whitespace-pre-wrap">
            {req.target || "No target recorded"}
          </pre>
          <p className="text-muted-foreground mt-3 text-[13px]">{reasonText(req.reason).long}</p>
        </div>

        <dl className="border-border-soft flex flex-col gap-2.5 border-b px-[18px] py-4 text-[12.5px]">
          <Field label="Action">
            <ActionName tool={req.tool} action={req.action} />
          </Field>
          <Field label="Method">
            <span className="font-mono">{req.method}</span>
          </Field>
          <Field label="Outcome">{outcome(req)}</Field>
          <Field label="Reason">
            <span className="font-mono">{req.reason}</span>
          </Field>
          {req.delegationId && (
            <Field label="Sub-agent">
              <span className="font-mono">{req.delegationId}</span>
            </Field>
          )}
          <Field label="When">{when}</Field>
        </dl>

        <div className="flex flex-col items-start gap-0.5 px-[10px] py-3">
          <Button variant="ghost" size="sm" onClick={() => onFilter(`${req.tool}:${req.action}`)}>
            <ListFilter /> Show others like this
          </Button>
          <Button variant="ghost" size="sm" asChild>
            <Link href={req.tool === "bash" ? "/permissions" : "/policy"}>
              {req.tool === "bash" ? "Change permissions" : "Change the rules"}
            </Link>
          </Button>
          <Button variant="ghost" size="sm" asChild>
            <Link href="/access">Cut off or widen this agent</Link>
          </Button>
        </div>
      </div>
    </div>
  );
}
