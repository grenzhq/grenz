import { Skeleton } from "@/components/ui/skeleton";
import { formatCount, percent } from "@/lib/format";
import type { Summary } from "@/lib/types";
import { cn } from "@/lib/utils";

/** Every settled request, in exactly one row, so the rows add up to the total.
 *  The log counts an approved request as an allow and an expired one as a deny;
 *  those come out of the rule-decided rows here. */
export function DecisionMix({ summary }: { summary: Summary | null }) {
  if (!summary) return <Skeleton className="mt-4 h-[220px] w-full" />;

  const approved = summary.approvalGranted + summary.rememberedGrant;
  const refused = summary.approvalDenied + summary.rememberedDeny;
  const expired = summary.approvalExpired;
  const rows = [
    { label: "Allowed by a rule", n: summary.allow - approved, dot: "bg-allow" },
    { label: "Approved by you", n: approved, dot: "bg-held" },
    { label: "Denied by you", n: refused, dot: "bg-tripwire" },
    { label: "Expired without an answer", n: expired, dot: "bg-chart-5" },
    { label: "Denied by Grenz", n: summary.deny - refused - expired, dot: "bg-deny" },
  ];

  if (summary.total === 0) {
    return <p className="text-muted-foreground mt-4 text-[13px]">Nothing decided in the last 24 hours.</p>;
  }

  return (
    <>
      <div aria-hidden className="mt-4 flex h-2 gap-0.5 overflow-hidden rounded-full">
        {rows
          .filter((r) => r.n > 0)
          .map((r) => (
            <span key={r.label} className={cn("min-w-[3px]", r.dot)} style={{ flexGrow: r.n, flexBasis: 0 }} />
          ))}
      </div>

      <dl className="mt-3 flex flex-col">
        {rows.map((r) => (
          <div
            key={r.label}
            className="border-border-soft flex items-center gap-2.5 border-b py-[9px] last:border-b-0"
          >
            <span className={cn("size-2 rounded-[2px]", r.n === 0 ? "bg-muted" : r.dot)} />
            <dt className={cn("flex-1 text-[13px]", r.n === 0 && "text-muted-foreground")}>{r.label}</dt>
            <dd className={cn("text-[13px] tabular-nums", r.n === 0 && "text-muted-foreground")}>
              {formatCount(r.n)}
            </dd>
            <dd className="text-muted-foreground w-12 text-right text-xs tabular-nums">
              {percent(r.n, summary.total)}
            </dd>
          </div>
        ))}
      </dl>
    </>
  );
}
