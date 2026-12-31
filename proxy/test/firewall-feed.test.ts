import { test, expect, describe } from "bun:test";
import { buildFirewallFeed } from "../src/firewall/feed.ts";
import type { LogEntry } from "../src/log/request-log.ts";

type Refusal = LogEntry & { id: number; occurrences: number };

function row(over: Partial<Refusal>): Refusal {
  return {
    id: 100,
    occurrences: 1,
    ts: 1000,
    agentId: "claude-code",
    upstream: "github",
    tool: "github",
    action: "repo:read",
    method: "GET",
    target: "/repos/o/r",
    decision: "deny",
    reason: "tripwire",
    forwarded: false,
    status: null,
    count: 0,
    shadow: false,
    delegationId: null,
    ...over,
  };
}

describe("buildFirewallFeed", () => {
  test("attaches the defense and keeps order and counts", () => {
    const { events } = buildFirewallFeed([
      row({ id: 147, reason: "token_revoked", occurrences: 3 }),
      row({ id: 100, reason: "tripwire" }),
    ]);
    expect(events.map((e) => [e.reason, e.defense.kind, e.occurrences])).toEqual([
      ["token_revoked", "identity", 3],
      ["tripwire", "trap", 1],
    ]);
  });

  test("totals add up occurrences per kind of defense", () => {
    const { totals } = buildFirewallFeed([
      row({ reason: "explicit_deny", occurrences: 4 }),
      row({ reason: "no_matching_allow", occurrences: 2 }),
      row({ reason: "dlp_secret_detected" }),
    ]);
    expect(totals).toEqual({ policy: 6, exfil: 1 });
  });

  test("carries forwarded and shadow so an observation is not shown as a block", () => {
    const { events } = buildFirewallFeed([row({ reason: "flow_denied", forwarded: true, shadow: true })]);
    expect(events[0]!.forwarded).toBe(true);
    expect(events[0]!.shadow).toBe(true);
  });

  test("a reason that is not a defense is left out", () => {
    expect(buildFirewallFeed([row({ reason: "explicit_allow" })])).toEqual({ events: [], totals: {} });
  });
});
