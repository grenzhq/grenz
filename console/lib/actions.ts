/**
 * Actions as something a person is about to do.
 *
 * An approval is a yes or no from someone who may have been elsewhere for an
 * hour. "claude-code wants to merge a pull request" can be answered at a glance;
 * "github:pr:merge" has to be translated first.
 */
const PHRASES: Readonly<Record<string, string>> = {
  "repo:read": "read a repository",
  "repo:write": "change a repository",
  "repo:delete": "delete a repository",
  "pr:read": "read a pull request",
  "pr:create": "open a pull request",
  "pr:update": "edit a pull request",
  "pr:comment": "comment on a pull request",
  "pr:merge": "merge into a branch",
  "pr:approve": "approve a pull request as you",
  "issue:read": "read an issue",
  "issue:create": "open an issue",
  "issue:update": "edit an issue",
  "issue:write": "create or edit an issue",
  "actions:read": "read CI runs",
  "actions:write": "change or run CI",
  "admin:write": "change repository settings or access",
  "data:delete": "delete something for good",
  "api:write": "make a change GitHub has no name for here",
  "comment:write": "write a comment",
  "comment:delete": "delete a comment",
  "attachment:delete": "delete an attachment",
  "message:send": "send a message",
  "message:update": "edit a message",
  "reaction:add": "add a reaction",
  "file:upload": "upload a file",
};

/** Why a request that a rule would have allowed is waiting anyway. The proxy
 *  appends these to the action as `pr:merge [flow]`. */
const TAGS: ReadonlyArray<readonly [RegExp, string]> = [
  [/^flow$/, "It read outside content earlier and is now sending something out."],
  [/^pin$/, "This is not the target it has been working on this session."],
  [/^first_use$/, "It has never done this before."],
  [/^schedule:closed$/, "It is outside the hours your policy allows."],
  [/^risk:high$/, "Many of its recent requests were refused."],
  [/^agent$/, "Your policy asks about this action for this agent."],
  [/^break_glass$/, "An emergency override is open. Your policy would normally refuse this."],
  [/^dlp:/, "The request carries something that looks like a credential."],
];

export interface ActionPhrase {
  readonly action: string;
  readonly phrase: string;
  /** Why it was held, when the reason is something other than a plain rule. */
  readonly because: string | null;
}

export function describeAction(raw: string): ActionPhrase {
  const m = /^(.*?) \[([^\]]*)\]$/.exec(raw);
  const action = m?.[1] ?? raw;
  const tag = m?.[2];
  const binary = /^exec:(.+)$/.exec(action)?.[1];
  const tool = /^call:(.+)$/.exec(action)?.[1];
  const phrase =
    PHRASES[action] ??
    (binary ? `run ${binary}` : tool ? `use the ${tool} tool` : `do ${action}`);
  return {
    action,
    phrase,
    because: tag === undefined ? null : (TAGS.find(([re]) => re.test(tag))?.[1] ?? tag),
  };
}
