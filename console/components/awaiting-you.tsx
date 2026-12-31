"use client";

import { useState } from "react";
import Link from "next/link";
import { CheckCircle2 } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { useConsole, useNow, type DecideResult } from "@/components/console-data";
import { describeAction } from "@/lib/actions";
import { countdown, secondsLeft } from "@/lib/format";
import type { Approval } from "@/lib/types";
import { cn } from "@/lib/utils";

/** Below this the countdown turns red: about as long as it takes to read the
 *  card and decide. */
const URGENT_SECONDS = 30;

const FAILURE: Partial<Record<DecideResult, string>> = {
  forbidden: "This console's token is not allowed to answer approvals.",
  failed: "That did not reach the proxy. Nothing was decided, so try again.",
};

/**
 * The only panel on the console that costs you something to ignore: an approval
 * left unanswered expires to a denial, so the countdown is the headline, not a
 * detail.
 */
export function AwaitingYou({ limit }: { limit?: number }) {
  const { approvals, ready } = useConsole();
  const shown = limit ? approvals.slice(0, limit) : approvals;

  if (!ready) {
    return (
      <div className="flex flex-col gap-3 px-[18px] py-4">
        <Skeleton className="h-4 w-3/5" />
        <Skeleton className="h-8 w-full" />
        <Skeleton className="h-[34px] w-full" />
      </div>
    );
  }

  if (approvals.length === 0) {
    return (
      <div className="flex flex-1 flex-col items-center justify-center gap-2 px-5 py-9 text-center">
        <CheckCircle2 className="text-muted-foreground/60 size-5" />
        <div className="text-[13px] font-medium">Nothing is waiting on you.</div>
        <p className="text-muted-foreground max-w-[32ch] text-[12.5px]">
          When your policy holds a request for a person, it shows up here.
        </p>
      </div>
    );
  }

  return (
    <div className="flex flex-col">
      {shown.map((a) => (
        <ApprovalCard key={a.id} approval={a} />
      ))}
      {limit && approvals.length > limit && (
        <Link href="/approvals" className="text-primary px-[18px] py-3 text-[12.5px] font-medium">
          {approvals.length - limit} more waiting
        </Link>
      )}
    </div>
  );
}

function ApprovalCard({ approval: a }: { approval: Approval }) {
  const { decide } = useConsole();
  const now = useNow();
  const [busy, setBusy] = useState<"approve" | "deny" | null>(null);
  const [failure, setFailure] = useState<string | null>(null);
  const [answered, setAnswered] = useState(false);

  const { phrase, because } = describeAction(a.action);
  const left = secondsLeft(a.expiresAt, now);
  const urgent = left <= URGENT_SECONDS;
  const share = Math.min(1, left / Math.max(1, (a.expiresAt - a.requestedAt) / 1000));

  const answer = async (action: "approve" | "deny") => {
    setBusy(action);
    setFailure(null);
    const result = await decide(a.id, action);
    setBusy(null);
    if (result === "needs_more") setAnswered(true);
    setFailure(FAILURE[result] ?? null);
  };

  return (
    <article className="border-border-soft relative border-b px-[18px] pt-4 pb-[18px] last:border-b-0">
      <div className="flex items-baseline gap-3">
        <h3 className="min-w-0 flex-1 text-[13.5px] leading-snug font-normal">
          <span className="font-semibold">{a.agentId}</span> wants to {phrase}
        </h3>
        <span
          className={cn(
            "shrink-0 font-mono text-[12.5px] font-medium tabular-nums",
            urgent ? "text-deny-foreground" : "text-held-foreground",
          )}
        >
          <span className="sr-only">Expires in </span>
          {countdown(a.expiresAt, now)}
        </span>
      </div>

      <div className="bg-card-inset mt-2.5 rounded-md border px-2.5 py-2 font-mono text-[12px] leading-relaxed break-words">
        {a.method !== "exec" && a.method !== "POST batch" && (
          <span className="text-muted-foreground">{a.method} </span>
        )}
        {a.target || a.action}
      </div>

      {because && <p className="mt-2 text-[12.5px]">{because}</p>}
      {a.context && <p className="text-muted-foreground mt-2 text-[12.5px]">{a.context.replaceAll("`", "")}</p>}
      {a.quorum > 1 && (
        <p className="text-muted-foreground mt-2 text-[12.5px]">
          {a.approvedBy.length} of {a.quorum} approvals so far. Each has to come from a different person.
        </p>
      )}
      {failure && (
        <p role="alert" className="text-deny-foreground mt-2 text-[12.5px]">
          {failure}
        </p>
      )}

      <div className="mt-3 grid grid-cols-2 gap-2">
        <Button
          variant="outline"
          className="h-[34px]"
          disabled={busy !== null}
          onClick={() => void answer("deny")}
        >
          {busy === "deny" ? "Denying" : "Deny"}
        </Button>
        <Button
          className="bg-allow-solid hover:bg-allow-solid/90 h-[34px] text-white"
          disabled={busy !== null || answered}
          onClick={() => void answer("approve")}
        >
          {busy === "approve" ? "Approving" : answered ? "You approved" : "Approve once"}
        </Button>
      </div>

      <span aria-hidden className="bg-border-soft absolute inset-x-0 bottom-0 h-0.5 overflow-hidden">
        <span
          className={cn(
            "block h-full origin-left transition-transform duration-1000 ease-linear motion-reduce:transition-none",
            urgent ? "bg-deny" : "bg-held/70",
          )}
          style={{ transform: `scaleX(${share})` }}
        />
      </span>
    </article>
  );
}
