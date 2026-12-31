import Link from "next/link";
import { Skeleton } from "@/components/ui/skeleton";
import { cn } from "@/lib/utils";

/**
 * The KPI lattice: cells sharing hairline rules rather than floating as cards.
 *
 * The rules come from a 1px grid gap over a border-coloured background, so they
 * stay exact however the grid wraps — no per-child border bookkeeping that
 * breaks the moment a column count changes.
 */
export function StatRow({ children, className }: { children: React.ReactNode; className?: string }) {
  return (
    <div
      className={cn(
        "bg-border grid grid-cols-2 gap-px overflow-hidden rounded-xl border lg:grid-cols-4",
        className,
      )}
    >
      {children}
    </div>
  );
}

/** One number and what it means. It links to the rows behind it, because the
 *  next question after "58 denied" is always "which ones?" */
export function Stat({
  label,
  value,
  valueClassName,
  footer,
  href,
}: {
  label: string;
  /** Null while the first read is still out. */
  value: React.ReactNode | null;
  valueClassName?: string;
  footer: React.ReactNode;
  href: string;
}) {
  return (
    <Link
      href={href}
      className="bg-card hover:bg-card-inset focus-visible:ring-ring/50 flex min-w-0 flex-col px-[18px] py-4 outline-none transition-colors focus-visible:ring-3 focus-visible:ring-inset"
    >
      <span className="text-muted-foreground text-[12.5px]">{label}</span>
      {value === null ? (
        <Skeleton className="mt-2 h-7 w-20" />
      ) : (
        <span
          className={cn(
            "mt-1.5 text-[30px] leading-none font-semibold tracking-tight tabular-nums",
            valueClassName,
          )}
        >
          {value}
        </span>
      )}
      <span className="text-muted-foreground mt-2.5 min-h-4 text-xs">{value === null ? "" : footer}</span>
    </Link>
  );
}
