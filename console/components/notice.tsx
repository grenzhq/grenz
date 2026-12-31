import { cn } from "@/lib/utils";

export interface Msg {
  readonly kind: "ok" | "err" | "warn" | "info";
  readonly text: string;
}

const TONE: Record<Msg["kind"], string> = {
  ok: "border-allow/30 bg-allow/10 text-allow-foreground",
  err: "border-deny/30 bg-deny/10 text-deny-foreground",
  warn: "border-held/30 bg-held/10 text-held-foreground",
  info: "bg-muted text-muted-foreground",
};

/** What came of the last thing you pressed. Announced, since it can appear
 *  away from where you are looking. */
export function Notice({ msg }: { msg: Msg | null }) {
  return (
    <div role="status" className={cn("rounded-lg border px-3.5 py-2.5 text-[13px]", msg ? TONE[msg.kind] : "hidden")}>
      {msg?.text}
    </div>
  );
}
