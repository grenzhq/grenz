"use client";

import { useEffect, useRef, useState } from "react";
import Link from "next/link";
import { CheckCircle2 } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { useConsole, useNow, type DecideResult } from "@/components/console-data";
import { describeRequest } from "@/lib/actions";
import { countdown, secondsLeft } from "@/lib/format";
import type { Approval } from "@/lib/types";
import { cn } from "@/lib/utils";

/** Below this the countdown turns red: about as long as it takes to read the
 *  card and decide. */
const URGENT_SECONDS = 30;
/** How long an answered card stays where it was. */
const LINGER_MS = 2500;
/** How long after the cards move before a click on one counts. */
const SETTLE_MS = 600;

const FAILURE: Partial<Record<DecideResult, string>> = {
  forbidden: "This console's token is not allowed to answer approvals.",
  failed: "That did not reach the proxy. Nothing was decided, so try again.",
};

interface Left {
  approval: Approval;
  text: string;
  at: number;
}

/**
 * Cards that are no longer waiting, held in place for a moment.
 *
 * If a card vanished the instant it was answered, the next one would slide up
 * and put its own Approve under the same pointer. A double-click would then
 * approve something nobody read. So a finished card keeps its place, and is
 * taken away only once the pointer has left the list.
 */
function useLingering(approvals: Approval[], pointerOver: boolean) {
  const answers = useRef(new Map<string, string>());
  const seen = useRef<Approval[]>([]);
  const [left, setLeft] = useState<Left[]>([]);
  const movedAt = useRef(0);

  useEffect(() => {
    const waiting = new Set(approvals.map((a) => a.id));
    const gone = seen.current.filter((a) => !waiting.has(a.id));
    seen.current = approvals;
    if (gone.length === 0) return;
    setLeft((held) => [
      ...held,
      ...gone.map((approval) => ({
        approval,
        at: Date.now(),
        text: answers.current.get(approval.id) ?? (approval.expiresAt <= Date.now() ? "No answer in time" : "No longer waiting"),
      })),
    ]);
  }, [approvals]);

  useEffect(() => {
    if (left.length === 0 || pointerOver) return;
    const oldest = Math.min(...left.map((l) => l.at));
    const t = setTimeout(
      () => {
        movedAt.current = Date.now();
        setLeft((held) => held.filter((l) => l.at + LINGER_MS > Date.now()));
      },
      Math.max(0, oldest + LINGER_MS - Date.now()) + 10,
    );
    return () => clearTimeout(t);
  }, [left, pointerOver]);

  return {
    left,
    /** Record what was answered before the queue drops the request. */
    note: (id: string, text: string) => answers.current.set(id, text),
    justMoved: () => Date.now() - movedAt.current < SETTLE_MS,
  };
}

/**
 * The only panel on the console that costs you something to ignore: an approval
 * left unanswered expires to a denial, so the countdown is the headline, not a
 * detail.
 */
export function AwaitingYou({ limit }: { limit?: number }) {
  const { approvals, ready } = useConsole();
  const [pointerOver, setPointerOver] = useState(false);
  const { left, note, justMoved } = useLingering(approvals, pointerOver);

  if (!ready) {
    return (
      <div className="flex flex-col gap-3 px-[18px] py-4">
        <Skeleton className="h-4 w-3/5" />
        <Skeleton className="h-8 w-full" />
        <Skeleton className="h-[34px] w-full" />
      </div>
    );
  }

  const cards = [
    ...approvals.map((approval) => ({ approval, outcome: null as string | null })),
    ...left.map((l) => ({ approval: l.approval, outcome: l.text })),
  ].sort((a, b) => a.approval.requestedAt - b.approval.requestedAt || a.approval.id.localeCompare(b.approval.id));
  const shown = limit ? cards.slice(0, limit) : cards;
  const more = approvals.length - shown.filter((c) => c.outcome === null).length;

  if (cards.length === 0) {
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
    <div
      className="flex flex-col"
      onPointerEnter={(e) => e.pointerType === "mouse" && setPointerOver(true)}
      onPointerLeave={() => setPointerOver(false)}
    >
      {shown.map((c) => (
        <ApprovalCard key={c.approval.id} approval={c.approval} outcome={c.outcome} note={note} justMoved={justMoved} />
      ))}
      {more > 0 && (
        <Link href="/approvals" className="text-primary px-[18px] py-3 text-[12.5px] font-medium hover:underline">
          {more} more waiting
        </Link>
      )}
    </div>
  );
}

function ApprovalCard({
  approval: a,
  outcome,
  note,
  justMoved,
}: {
  approval: Approval;
  /** Set once it has stopped waiting: what became of it. */
  outcome: string | null;
  note: (id: string, text: string) => void;
  justMoved: () => boolean;
}) {
  const { decide } = useConsole();
  const now = useNow();
  const [busy, setBusy] = useState<"approve" | "deny" | null>(null);
  const [failure, setFailure] = useState<string | null>(null);
  const [answered, setAnswered] = useState(false);

  const { phrase, because, permanent } = describeRequest(a.action, a.target, a.method);
  const left = secondsLeft(a.expiresAt, now);
  const urgent = left <= URGENT_SECONDS;
  const share = Math.min(1, left / Math.max(1, (a.expiresAt - a.requestedAt) / 1000));

  const answer = async (action: "approve" | "deny") => {
    if (justMoved()) return;
    setBusy(action);
    setFailure(null);
    note(a.id, action === "approve" ? "You approved it" : "You denied it");
    const result = await decide(a.id, action);
    setBusy(null);
    if (result === "needs_more") setAnswered(true);
    if (result === "gone") note(a.id, "No longer waiting");
    setFailure(FAILURE[result] ?? null);
  };

  return (
    <article
      className={cn(
        "border-border-soft relative border-b px-[18px] pt-4 pb-[18px] transition-opacity last:border-b-0",
        outcome && "opacity-60",
      )}
    >
      <div className="flex items-baseline gap-3">
        <h3 className="min-w-0 flex-1 text-[13.5px] leading-snug font-normal break-words">
          <span className="font-semibold">{a.agentId}</span> wants to {phrase}
        </h3>
        {!outcome && (
          <span
            className={cn(
              "shrink-0 font-mono text-[12.5px] font-medium tabular-nums",
              urgent ? "text-deny-foreground" : "text-held-foreground",
            )}
          >
            <span className="sr-only">Expires in </span>
            {countdown(a.expiresAt, now)}
          </span>
        )}
      </div>

      <div className="bg-card-inset mt-2.5 rounded-md border px-2.5 py-2 font-mono text-[12px] leading-relaxed break-words">
        {a.method !== "exec" && a.method !== "POST batch" && (
          <span className={permanent ? "text-deny-foreground" : "text-muted-foreground"}>{a.method} </span>
        )}
        {a.target || a.action}
      </div>

      {permanent && <p className="text-deny-foreground mt-2 text-[12.5px]">This is hard or impossible to undo.</p>}
      {because && <p className="mt-2 text-[12.5px]">{because}</p>}
      {a.context && <p className="text-muted-foreground mt-2 text-[12.5px]">{a.context.replaceAll("`", "")}</p>}
      {a.quorum > 1 && (
        <p className="text-muted-foreground mt-2 text-[12.5px]">
          {a.approvedBy.length} of {a.quorum} approvals so far. Each has to come from a different person.
        </p>
      )}
      {failure && !outcome && (
        <p role="alert" className="text-deny-foreground mt-2 text-[12.5px]">
          {failure}
        </p>
      )}

      {outcome ? (
        <p role="status" className="mt-3 flex h-[34px] items-center justify-center select-none text-[13px] font-medium">
          {outcome}
        </p>
      ) : (
        <div className="mt-3 grid grid-cols-2 gap-2 select-none">
          <Button variant="outline" className="h-[34px]" disabled={busy !== null} onClick={() => void answer("deny")}>
            {busy === "deny" ? "Denying" : "Deny"}
          </Button>
          <Button
            variant={permanent ? "outline" : "default"}
            className={cn(
              "h-[34px]",
              permanent
                ? "border-deny/40 text-deny-foreground hover:bg-deny/10 hover:text-deny-foreground"
                : "bg-allow-solid hover:bg-allow-solid/90 text-white",
            )}
            disabled={busy !== null || answered}
            onClick={() => void answer("approve")}
          >
            {busy === "approve" ? "Approving" : answered ? "You approved" : "Approve once"}
          </Button>
        </div>
      )}

      {!outcome && (
        <span aria-hidden className="bg-border-soft absolute inset-x-0 bottom-0 h-0.5 overflow-hidden">
          <span
            className={cn(
              "block h-full origin-left transition-transform duration-1000 ease-linear motion-reduce:transition-none",
              urgent ? "bg-deny" : "bg-held/70",
            )}
            style={{ transform: `scaleX(${share})` }}
          />
        </span>
      )}
    </article>
  );
}
