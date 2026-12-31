/** Shapes the proxy's admin API returns, as the console consumes them. */

export type Decision = "allow" | "deny" | "require_approval";

export interface Summary {
  window_hours: number;
  total: number;
  allow: number;
  deny: number;
  approvalGranted: number;
  approvalDenied: number;
  approvalExpired: number;
  rememberedGrant: number;
  rememberedDeny: number;
  pending: number;
  /** One entry per clock hour, oldest first. The three counts never overlap. */
  hourly: Array<{ t: number; allow: number; approved: number; deny: number }>;
  would_block: Array<{ tool: string; action: string; decision: string; n: number }>;
}

export interface RequestRow {
  id: number;
  ts: number;
  agentId: string;
  upstream: string;
  tool: string;
  action: string;
  method: string;
  target: string;
  decision: Decision;
  reason: string;
  forwarded: boolean;
  status: number | null;
  /** Let through by `grenz run --shadow` although the policy said no. */
  shadow: boolean;
  /** Set when a sub-agent made the request with a delegated token. */
  delegationId: string | null;
}

export interface Approval {
  id: string;
  agentId: string;
  tool: string;
  /** May end in a tag saying what forced the prompt, like `pr:merge [flow]`. */
  action: string;
  target: string;
  method: string;
  /** The rule's own note, or what an earlier action has to do with this one. */
  context?: string | null;
  requestedAt: number;
  expiresAt: number;
  quorum: number;
  approvedBy: string[];
}

export interface BroadGrant {
  pattern: string;
  matches: string[];
}

export interface UpstreamExposure {
  upstream: string;
  type: string;
  enumerable: boolean;
  autoAllow: string[];
  requiresApproval: string[];
  broadGrants: BroadGrant[];
  rawPatterns?: { allow: string[]; requireApproval: string[]; deny: string[] };
}

export interface DelegationExposure {
  id: string;
  note: string;
  actions: string[];
  expiresInSeconds: number;
}

export type Severity = "low" | "elevated" | "high";

export interface BlastRadius {
  agent: string;
  severity: Severity;
  upstreams: UpstreamExposure[];
  delegations: DelegationExposure[];
  reasons: string[];
}

export interface AgentBudget {
  agent: string;
  limit: number | null;
  override: boolean;
  spent: number;
  upstreams: Array<{ upstream: string; limit: number; spent: number }>;
}

export interface AgentRisk {
  agent: string;
  level: Severity;
  score: number;
  reasons: string[];
  total: number;
  deny: number;
}

export type DefenseKind = "trap" | "trifecta" | "identity" | "exfil" | "gate" | "rate" | "policy";

/** What a defense refused in the last 24 hours, each distinct request once. */
export interface Firewall {
  events: FirewallEvent[];
  totals: Partial<Record<DefenseKind, number>>;
}

export interface FirewallEvent {
  /** Grows each time the same thing is refused again. */
  id: number;
  ts: number;
  agentId: string;
  tool: string;
  action: string;
  target: string;
  decision: Decision;
  reason: string;
  forwarded: boolean;
  shadow: boolean;
  occurrences: number;
  defense: { code: string; label: string; kind: DefenseKind; blurb: string; severity: string };
}
