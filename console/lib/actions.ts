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
  "data:delete": "delete or overwrite something",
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

/** Actions a second request cannot simply put back. */
const PERMANENT: ReadonlySet<string> = new Set([
  "repo:delete", "data:delete", "comment:delete", "attachment:delete", "exec:rm", "exec:rmdir", "exec:shred",
]);

/** Targets that say more than the action does, most specific first. */
const NAMED: ReadonlyArray<readonly [action: RegExp, target: RegExp, phrase: (...parts: string[]) => string]> = [
  [/^pr:merge$/, /^\/repos\/([^/]+\/[^/]+)\/pulls\/(\d+)\/merge$/, (repo, n) => `merge pull request #${n} in ${repo}`],
  [/^pr:approve$/, /^\/repos\/([^/]+\/[^/]+)\/pulls\/(\d+)\//, (repo, n) => `approve pull request #${n} in ${repo} as you`],
  [/^data:delete$/, /^\/repos\/([^/]+\/[^/]+)\/git\/refs\/heads\/(.+)$/, (repo, ref) => `delete the branch ${ref} in ${repo}`],
  [/^data:delete$/, /^\/repos\/([^/]+\/[^/]+)\/git\/refs\/tags\/(.+)$/, (repo, ref) => `delete the tag ${ref} in ${repo}`],
  [/^repo:delete$/, /^\/repos\/([^/]+\/[^/]+)$/, (repo) => `delete the repository ${repo}`],
  [/^exec:git$/, /^git push (?:-u |--set-upstream )?([\w./-]+) ([\w./-]+)$/, (remote, ref) => `push ${ref} to ${remote}`],
];

export interface ActionPhrase {
  readonly action: string;
  /** Completes "claude-code wants to …". */
  readonly phrase: string;
  /** Why it was held, when the reason is something other than a plain rule. */
  readonly because: string | null;
  readonly permanent: boolean;
}

export function describeRequest(raw: string, target: string, method: string): ActionPhrase {
  const m = /^(.*?) \[([^\]]*)\]$/.exec(raw);
  const action = m?.[1] ?? raw;
  const tag = m?.[2];
  return {
    action,
    phrase: phraseFor(action, target, method),
    because: tag === undefined ? null : (TAGS.find(([re]) => re.test(tag))?.[1] ?? tag),
    permanent: PERMANENT.has(action),
  };
}

function phraseFor(action: string, target: string, method: string): string {
  // A force push loses commits the same way a delete does, so the two share an
  // action. The person answering still has to be told which one it is.
  const forced = method !== "DELETE" ? /^\/repos\/([^/]+\/[^/]+)\/git\/refs\/(?:heads|tags)\/(.+)$/.exec(target) : null;
  if (action === "data:delete" && forced) return `force-push over ${forced[2]} in ${forced[1]}`;
  for (const [forAction, forTarget, phrase] of NAMED) {
    const parts = forAction.test(action) ? forTarget.exec(target) : null;
    if (parts) return phrase(...parts.slice(1));
  }
  const binary = /^exec:(.+)$/.exec(action)?.[1];
  if (binary) {
    // `git push --force …` is a push that would otherwise read as "run git".
    const verb = /^\S+ ([a-z][a-z-]*)(?= |$)/.exec(target)?.[1];
    return verb && target.startsWith(`${binary} `) ? `run ${binary} ${verb}` : `run ${binary}`;
  }
  const tool = /^call:(.+)$/.exec(action)?.[1];
  return PHRASES[action] ?? (tool ? `use the ${tool} tool` : `do ${action}`);
}
