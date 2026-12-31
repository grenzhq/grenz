/**
 * The console offers action names as one-click chips and presets. It cannot
 * import the adapters at runtime, so this is what keeps the two in step: a name
 * the proxy never produces would be a rule that silently matches nothing.
 */
import { test, expect, describe } from "bun:test";
import { SUGGESTED_ACTIONS, TOOL_PRESETS } from "../../console/lib/tools.ts";
import { actionVocabulary } from "../src/adapters/vocabulary.ts";
import { MCP_TRANSPORT_ACTIONS } from "../src/adapters/mcp.ts";
import { compilePolicyObject } from "../src/policy/compile.ts";
import { classifyAction } from "../src/adapters/classify.ts";
import { globMatch } from "../src/policy/glob.ts";

/** `call:<tool>` is the fallback for tools an MCP adapter has no name for. */
function known(type: string, pattern: string): boolean {
  if (type !== "github" && pattern === "call:*") return true;
  const vocabulary = actionVocabulary(type) ?? MCP_TRANSPORT_ACTIONS;
  return vocabulary.some((action) => globMatch(pattern, action));
}

describe("console tool catalogue", () => {
  for (const [type, actions] of Object.entries(SUGGESTED_ACTIONS)) {
    test(`every ${type} suggestion is an action the proxy can produce`, () => {
      expect(actions.filter((a) => !known(type, a))).toEqual([]);
    });
  }

  for (const preset of TOOL_PRESETS) {
    test(`the ${preset.tool} preset compiles, matches, and allows nothing irreversible`, () => {
      const { allow, require_approval, deny } = preset.seed;
      expect([...allow, ...require_approval, ...deny].filter((a) => !known(preset.tool, a))).toEqual([]);
      const grant = { tool: preset.tool, allow: [...allow], require_approval: [...require_approval], deny: [...deny] };
      expect(compilePolicyObject({ agent: "a", on_behalf_of: "b", grants: [grant] }).ok).toBe(true);
      const risky = allow.filter(
        (a) => !["session:*", "tools:list"].includes(a) && ["destructive", "exfil"].includes(classifyAction(preset.tool, a)),
      );
      expect(risky).toEqual([]);
    });
  }
});
