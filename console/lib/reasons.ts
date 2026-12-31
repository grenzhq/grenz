/** Reason codes in words. The code itself stays visible in the detail panel,
 *  because that is what you grep for and write policy tests against. */
interface ReasonText {
  /** A few words, for a table cell. */
  readonly short: string;
  /** One sentence, for the detail panel. */
  readonly long: string;
}

const REASONS: Readonly<Record<string, ReasonText>> = {
  explicit_allow: { short: "Allowed by a rule", long: "A rule in your policy allows this action." },
  explicit_deny: { short: "Denied by a rule", long: "A rule in your policy refuses this action." },
  approval_required: { short: "Needs approval", long: "Your policy asks for a person's answer first." },
  no_matching_allow: { short: "No rule allows it", long: "Nothing in your policy allows this, so it was refused by default." },
  no_grant_for_tool: { short: "Tool not in policy", long: "Your policy grants nothing on this tool, so it was refused by default." },
  approval_granted: { short: "You approved it", long: "Someone approved this request, and it went through once." },
  approval_denied: { short: "You denied it", long: "Someone denied this request." },
  approval_expired: { short: "No answer in time", long: "Nobody answered before the request expired, so it was refused." },
  approval_abandoned: { short: "Agent hung up", long: "The agent disconnected while waiting, so the request was dropped." },
  approval_capacity: { short: "Too many waiting", long: "Too many requests were already waiting for an answer." },
  approval_remembered_grant: { short: "Approved earlier", long: "You approved the same request a moment ago, and that answer was reused." },
  approval_remembered_deny: { short: "Denied earlier", long: "You denied the same request a moment ago, and that answer was reused." },
  approvals_unavailable: { short: "Nobody to ask", long: "This needs approval, but approvals are not running on this proxy." },
  jit_grant: { short: "Temporary grant", long: "A temporary grant allows this until it expires." },
  budget_exceeded: { short: "Hourly limit hit", long: "The agent used up its hourly budget." },
  agent_budget_exceeded: { short: "Hourly limit hit", long: "The agent used up its own hourly budget." },
  upstream_budget_exceeded: { short: "Tool limit hit", long: "The hourly budget for this tool is used up." },
  delegation_budget_exceeded: { short: "Sub-agent limit hit", long: "This sub-agent used up its hourly budget." },
  unknown_upstream: { short: "Unknown tool", long: "The agent asked for a tool that is not configured." },
  invalid_token: { short: "Bad token", long: "The token does not belong to any agent." },
  agent_token_expired: { short: "Token expired", long: "The agent's token is past its expiry date." },
  delegation_root_missing: { short: "Parent agent gone", long: "The agent that created this sub-token no longer exists." },
  token_revoked: { short: "Agent cut off", long: "This agent is cut off. Every request is refused until you restore it." },
  revocation_stale: { short: "Revocations stale", long: "The fleet's revocation list is out of date, so everything is refused until it refreshes." },
  delegation_scope: { short: "Beyond its scope", long: "A sub-agent asked for more than its parent handed down." },
  delegation_target_scope: { short: "Outside its reach", long: "A sub-agent reached for a target its parent did not hand down." },
  agent_target_scope: { short: "Outside its reach", long: "This agent is confined to certain targets, and this is not one of them." },
  agent_action_scope: { short: "Beyond its scope", long: "This agent is confined to certain actions, and this is not one of them." },
  agent_policy_unresolved: { short: "Profile missing", long: "The agent's policy profile could not be found, so it was refused." },
  schedule_closed: { short: "Outside hours", long: "Your policy does not allow this at this time of day." },
  first_use_denied: { short: "First time", long: "The agent had never done this before, and your policy refuses first tries." },
  flow_denied: { short: "Risky sequence", long: "The agent read outside content and then tried to send something out." },
  tripwire: { short: "Tripwire", long: "The agent touched a tripwire, so its token was revoked on the spot." },
  decoy_token: { short: "Decoy token", long: "Someone used a planted token that nothing legitimate holds. It was revoked." },
  decoy_upstream: { short: "Decoy tool", long: "The agent reached for a planted tool nothing legitimate uses. It was revoked." },
  wrong_listener: { short: "Wrong door", long: "A valid agent token arrived on the admin address, which can mean it was stolen." },
  pin_violation: { short: "Left its target", long: "The agent moved to a target it had not been working on this session." },
  unresolved_target: { short: "Target unclear", long: "Part of the command is only known when it runs, so no rule could match it." },
  unresolved_approval: { short: "Target unclear", long: "Part of the command is only known when it runs, so it needs a person's answer." },
  exec_undecidable: { short: "Command unclear", long: "Grenz could not tell what this command would run, so it was refused." },
  exec_parse_failed: { short: "Command unreadable", long: "This is not a shell command Grenz can read, so it was refused." },
  dlp_secret_detected: { short: "Secret in request", long: "The request carried something that looks like a credential, so it never left." },
  egress_blocked: { short: "Wrong address", long: "The request would have left for an address other than the configured one." },
  response_too_large: { short: "Response too big", long: "The answer was larger than your policy allows, so it was withheld." },
  unsupported_request: { short: "Not understood", long: "Grenz does not recognise this kind of request, so it was refused." },
  malformed_policy: { short: "Policy broken", long: "The policy could not be read, so everything is refused." },
  credential_missing: { short: "No credential", long: "The vault has no credential for this tool. Add it with grenz vault set." },
  vault_error: { short: "Vault error", long: "The vault could not be opened, so nothing was sent." },
  upstream_error: { short: "Tool unreachable", long: "The policy allowed it, but the tool did not answer." },
  internal_error: { short: "Internal error", long: "Something failed inside the proxy, so the request was refused." },
};

export function reasonText(code: string): ReasonText {
  return REASONS[code] ?? { short: code, long: code };
}

export const REASON_CODES: readonly string[] = Object.keys(REASONS);
