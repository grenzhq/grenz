"use client";

import type { CapState } from "@/lib/capabilities";
import { cn } from "@/lib/utils";

const OPTIONS: ReadonlyArray<{ value: CapState; on: string }> = [
  { value: "allow", on: "bg-allow/15" },
  { value: "ask", on: "bg-held/15" },
  { value: "block", on: "bg-deny/15" },
];

export const STATE_WORD: Record<CapState, string> = { allow: "Allow", ask: "Ask me", block: "Block" };

export const STATE_TONE: Record<CapState, string> = {
  allow: "text-allow-foreground",
  ask: "text-held-foreground",
  block: "text-deny-foreground",
};

/** Allow / Ask me / Block — the three states a capability can be in, which are
 *  the policy's three clauses wearing words a person would use. */
export function StateToggle({
  value,
  onChange,
  label,
  disabled,
}: {
  /** Null when nothing has been chosen. */
  value: CapState | null;
  onChange: (next: CapState) => void;
  label: string;
  disabled?: boolean;
}) {
  return (
    <div
      role="radiogroup"
      aria-label={label}
      className="bg-card-inset flex w-[204px] shrink-0 gap-0.5 rounded-lg border p-[3px]"
    >
      {OPTIONS.map((o) => {
        const active = value === o.value;
        return (
          <button
            key={o.value}
            type="button"
            role="radio"
            aria-checked={active}
            disabled={disabled}
            onClick={() => onChange(o.value)}
            className={cn(
              "focus-visible:ring-ring/50 h-[26px] flex-1 rounded-md text-[12px] font-medium outline-none transition-colors focus-visible:ring-3",
              active ? cn(o.on, STATE_TONE[o.value]) : "text-muted-foreground hover:text-foreground",
              disabled && "cursor-not-allowed opacity-50",
            )}
          >
            {STATE_WORD[o.value]}
          </button>
        );
      })}
    </div>
  );
}
