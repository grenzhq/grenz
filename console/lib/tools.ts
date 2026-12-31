/**
 * What each tool's adapter can call an action, and a sensible first policy for
 * it. A name that no adapter produces is worse than no suggestion: a rule for
 * `pr:write` looks like protection and matches nothing. So
 * `proxy/test/console-tools.test.ts` checks every name here against the proxy's
 * own vocabulary, and compiles every preset.
 */

export interface ToolPreset {
  readonly tool: string;
  readonly label: string;
  readonly seed: {
    readonly allow: readonly string[];
    readonly require_approval: readonly string[];
    readonly deny: readonly string[];
  };
}

/** An MCP client cannot connect without these, so every MCP preset has them. */
const MCP_HANDSHAKE = ["session:*", "tools:list"] as const;

export const TOOL_PRESETS: readonly ToolPreset[] = [
  {
    tool: "github",
    label: "GitHub",
    seed: {
      allow: ["repo:read", "pr:read", "pr:create", "pr:comment", "issue:read", "issue:create", "search:read"],
      require_approval: [
        "repo:write", "pr:merge", "pr:approve", "data:delete", "actions:write", "admin:write", "repo:delete",
      ],
      deny: [],
    },
  },
  {
    tool: "linear",
    label: "Linear",
    seed: {
      allow: [...MCP_HANDSHAKE, "issue:read", "comment:read", "project:read", "doc:read", "directory:read"],
      require_approval: ["issue:write", "comment:write", "comment:delete", "attachment:delete"],
      deny: [],
    },
  },
  {
    tool: "slack",
    label: "Slack",
    seed: {
      allow: [...MCP_HANDSHAKE, "channel:read", "message:read", "directory:read"],
      require_approval: ["message:send", "message:update", "file:upload", "call:*"],
      deny: [],
    },
  },
];

/** Offered as click-to-add chips, most used first. */
export const SUGGESTED_ACTIONS: Readonly<Record<string, readonly string[]>> = {
  github: [
    "repo:read", "pr:read", "pr:create", "pr:comment", "issue:read", "issue:create", "issue:update",
    "pr:update", "repo:write", "pr:merge", "pr:approve", "data:delete", "actions:read", "actions:write",
    "admin:write", "repo:delete", "search:read", "user:read", "org:read", "api:read", "api:write",
  ],
  linear: [
    "session:*", "tools:list", "issue:read", "issue:write", "comment:read", "comment:write",
    "comment:delete", "project:read", "project:write", "doc:read", "doc:write", "directory:read",
  ],
  slack: [
    "session:*", "tools:list", "channel:read", "message:read", "message:send", "message:update",
    "reaction:add", "file:upload", "directory:read", "call:*",
  ],
  mcp: ["session:*", "tools:list", "call:*"],
};
