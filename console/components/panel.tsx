import { Card, CardAction, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { cn } from "@/lib/utils";

/** A titled card whose content runs edge to edge: the shape almost every
 *  section of the console has, so its spacing is decided once. */
export function Panel({
  title,
  description,
  action,
  className,
  children,
}: {
  title: React.ReactNode;
  description?: React.ReactNode;
  action?: React.ReactNode;
  className?: string;
  children: React.ReactNode;
}) {
  return (
    <Card className={cn("min-w-0 gap-0 overflow-hidden py-0", className)}>
      <CardHeader className="border-b px-[18px] py-3.5 [.border-b]:pb-3.5">
        <CardTitle className="flex items-center gap-2 text-[14.5px]">{title}</CardTitle>
        {description && <CardDescription className="text-[12.5px]">{description}</CardDescription>}
        {action && <CardAction>{action}</CardAction>}
      </CardHeader>
      {children}
    </Card>
  );
}

export function CountPill({ n }: { n: number }) {
  if (n === 0) return null;
  return (
    <span className="bg-held/15 text-held-foreground inline-flex h-[18px] min-w-[18px] items-center justify-center rounded-full px-1.5 text-[11px] font-semibold tabular-nums">
      {n}
    </span>
  );
}
