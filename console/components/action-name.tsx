import { cn } from "@/lib/utils";

/** `github pr:merge`. The tool is quieter than the action, because down a list
 *  the action is the part that changes. */
export function ActionName({ tool, action, className }: { tool: string; action: string; className?: string }) {
  return (
    <span className={cn("font-mono", className)} title={`${tool}:${action}`}>
      <span className="text-muted-foreground">{tool}</span> {action}
    </span>
  );
}
