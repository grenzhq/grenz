"use client";

import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { Skeleton } from "@/components/ui/skeleton";
import { ActionName } from "@/components/action-name";
import { DecisionBadge } from "@/components/decision-badge";
import { useConsole, useNow } from "@/components/console-data";
import { timeAgo } from "@/lib/format";
import { reasonText } from "@/lib/reasons";
import type { RequestRow } from "@/lib/types";

/**
 * In a narrow space a row is two lines (action over target) beside its verdict;
 * the columns come in as there is room for them, measured on the table itself
 * because the sidebar and the detail panel both take from it.
 */
export function RequestsTable({
  rows,
  selectedId,
  onSelect,
  showReason = false,
  emptyMessage,
}: {
  rows: RequestRow[];
  selectedId?: number | null;
  onSelect: (r: RequestRow) => void;
  showReason?: boolean;
  emptyMessage: string;
}) {
  const { ready } = useConsole();
  const now = useNow();

  if (!ready) {
    return (
      <div className="flex flex-col gap-3.5 px-[18px] py-4">
        {Array.from({ length: 8 }, (_, i) => (
          <Skeleton key={i} className="h-5 w-full" />
        ))}
      </div>
    );
  }

  if (rows.length === 0) {
    return (
      <div className="text-muted-foreground flex flex-1 items-center justify-center px-5 py-12 text-center text-[13px]">
        {emptyMessage}
      </div>
    );
  }

  return (
    <div className="@container">
    <Table className="table-fixed text-[13px]">
      <TableHeader className="[&_th]:text-muted-foreground [&_th]:h-9 [&_th]:text-xs">
        <TableRow className="hover:bg-transparent">
          <TableHead className="w-[58px] pl-[18px]">When</TableHead>
          <TableHead className="hidden w-[112px] @2xl:table-cell">Agent</TableHead>
          <TableHead className="@2xl:w-[180px]">Action</TableHead>
          <TableHead className="hidden @2xl:table-cell">Target</TableHead>
          {showReason && <TableHead className="hidden w-[140px] @4xl:table-cell">Why</TableHead>}
          <TableHead className="w-[104px] pr-[18px] text-right">Decision</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {rows.map((r) => (
          <TableRow
            key={r.id}
            tabIndex={0}
            aria-selected={selectedId === r.id}
            data-state={selectedId === r.id ? "selected" : undefined}
            onClick={() => onSelect(r)}
            onKeyDown={(e) => {
              if (e.key === "Enter" || e.key === " ") {
                e.preventDefault();
                onSelect(r);
              }
            }}
            className="border-border-soft focus-visible:bg-muted/60 cursor-pointer outline-none"
          >
            <TableCell className="text-muted-foreground py-2.5 pl-[18px] tabular-nums">
              {timeAgo(r.ts, now)}
            </TableCell>
            <TableCell className="hidden truncate py-2.5 @2xl:table-cell">{r.agentId}</TableCell>
            <TableCell className="truncate py-2.5">
              <ActionName tool={r.tool} action={r.action} className="text-[12.5px]" />
              <span className="text-muted-foreground mt-0.5 line-clamp-2 font-mono text-[11.5px] break-all whitespace-normal @2xl:hidden">
                {r.target}
              </span>
            </TableCell>
            <TableCell
              className="text-muted-foreground hidden truncate py-2.5 font-mono text-[12.5px] @2xl:table-cell"
              title={r.target}
            >
              <Target text={r.target} />
            </TableCell>
            {showReason && (
              <TableCell
                className="text-muted-foreground hidden truncate py-2.5 @4xl:table-cell"
                title={reasonText(r.reason).long}
              >
                {r.reason !== "explicit_allow" && reasonText(r.reason).short}
              </TableCell>
            )}
            <TableCell className="py-2.5 pr-[18px] text-right">
              <DecisionBadge decision={r.decision} />
            </TableCell>
          </TableRow>
        ))}
      </TableBody>
    </Table>
    </div>
  );
}

/** A path is told apart by its end, so that is the part that is kept. */
function Target({ text }: { text: string }) {
  const cut = text.startsWith("/") ? text.split("/").slice(0, -2).join("/").length : 0;
  if (cut < 8) return text;
  return (
    <span className="flex">
      <span className="truncate">{text.slice(0, cut)}</span>
      <span className="max-w-[85%] shrink-0 truncate">{text.slice(cut)}</span>
    </span>
  );
}
