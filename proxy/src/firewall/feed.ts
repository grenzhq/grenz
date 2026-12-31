/**
 * Firewall-activity feed assembly — pure.
 *
 * Attaches to each repeated refusal the defense its reason code belongs to, and
 * adds them up per kind of defense. Operational visibility over the plain log;
 * no state, no I/O.
 */
import type { Decision } from "../policy/types.ts";
import type { LogEntry } from "../log/request-log.ts";
import { classifyDefense, type DefenseInfo, type DefenseKind } from "./defenses.ts";

export interface FirewallEvent {
  /** The newest log row counted here. Grows when it happens again. */
  readonly id: number;
  readonly ts: number;
  readonly agentId: string;
  readonly tool: string;
  readonly action: string;
  readonly target: string;
  readonly decision: Decision;
  readonly reason: string;
  /**
   * Whether the request was forwarded despite this reason. True under
   * `--shadow` for the behavioural gates (the request was OBSERVED, not
   * blocked), and true for `response_too_large` (the request went upstream; the
   * response was withheld). The console uses this to phrase enforced vs. shadow.
   */
  readonly forwarded: boolean;
  readonly shadow: boolean;
  /** How often this happened in the window. */
  readonly occurrences: number;
  readonly defense: DefenseInfo;
}

export interface FirewallFeed {
  readonly events: FirewallEvent[];
  readonly totals: Partial<Record<DefenseKind, number>>;
}

export function buildFirewallFeed(
  rows: ReadonlyArray<LogEntry & { id: number; occurrences: number }>,
): FirewallFeed {
  const events: FirewallEvent[] = [];
  const totals: Partial<Record<DefenseKind, number>> = {};
  for (const r of rows) {
    const defense = classifyDefense(r.reason);
    if (!defense) continue; // rows arrive pre-filtered; stay closed if one slips
    totals[defense.kind] = (totals[defense.kind] ?? 0) + r.occurrences;
    events.push({
      id: r.id,
      ts: r.ts,
      agentId: r.agentId,
      tool: r.tool,
      action: r.action,
      target: r.target,
      decision: r.decision,
      reason: r.reason,
      forwarded: r.forwarded,
      shadow: r.shadow ?? false,
      occurrences: r.occurrences,
      defense,
    });
  }
  return { events, totals };
}
