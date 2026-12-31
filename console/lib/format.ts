import type { Decision, Severity } from "@/lib/types";

/** How long ago, coarse enough that a list of recent rows does not flicker
 *  through every second. */
export function timeAgo(ts: number, now = Date.now()): string {
  const s = Math.max(0, Math.round((now - ts) / 1000));
  if (s < 10) return "now";
  if (s < 60) return `${Math.floor(s / 10) * 10}s`;
  if (s < 3600) return `${Math.floor(s / 60)}m`;
  if (s < 86400) return `${Math.floor(s / 3600)}h`;
  return `${Math.floor(s / 86400)}d`;
}

/** The same, as it reads inside a sentence: "now", "40s ago". */
export function agoPhrase(ts: number, now = Date.now()): string {
  const t = timeAgo(ts, now);
  return t === "now" ? "just now" : `${t} ago`;
}

/** Seconds left, as m:ss — the shape an approval countdown wants. */
export function countdown(untilMs: number, now = Date.now()): string {
  const s = secondsLeft(untilMs, now);
  return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;
}

export function secondsLeft(untilMs: number, now = Date.now()): number {
  return Math.max(0, Math.ceil((untilMs - now) / 1000));
}

/** A length of time in words short enough for a row: "14m 5s", "1h 20m". */
export function duration(secs: number): string {
  if (secs <= 0) return "expired";
  const h = Math.floor(secs / 3600);
  const m = Math.floor((secs % 3600) / 60);
  if (h) return m ? `${h}h ${m}m` : `${h}h`;
  if (m) return secs % 60 ? `${m}m ${secs % 60}s` : `${m}m`;
  return `${secs}s`;
}

export const decisionLabel: Record<Decision, string> = {
  allow: "Allowed",
  deny: "Denied",
  require_approval: "Held",
};

/** Risk and blast-radius severities reuse the decision colour vocabulary. */
export function severityTone(severity: Severity | undefined): Decision {
  if (severity === "high") return "deny";
  if (severity === "elevated") return "require_approval";
  return "allow";
}

export function formatCount(n: number): string {
  return n.toLocaleString("en-US");
}

/** A share of a total. Never rounds something real down to 0% or a near-miss up
 *  to 100%. */
export function percent(n: number, total: number): string {
  if (total === 0 || n === 0) return "0%";
  const p = (n / total) * 100;
  if (p < 0.1) return "<0.1%";
  if (p > 99.9 && n < total) return ">99.9%";
  return p === 100 ? "100%" : `${p.toFixed(1)}%`;
}
