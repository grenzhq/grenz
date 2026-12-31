import { test, expect, describe } from "bun:test";
import { githubAdapter, GITHUB_ACTIONS } from "../src/adapters/github.ts";
import { isUnsupported, type AdapterRequest } from "../src/adapters/types.ts";

function req(method: string, path: string): AdapterRequest {
  return { method, path, query: "", body: new Uint8Array(0), contentType: null };
}

function actionOf(method: string, path: string): string {
  const out = githubAdapter.map(req(method, path));
  if (isUnsupported(out)) throw new Error(out.unsupported);
  expect(out.actions.length).toBe(1);
  return out.actions[0]!;
}

describe("github adapter", () => {
  const cases: Array<[method: string, path: string, action: string]> = [
    ["GET", "/repos/o/r", "repo:read"],
    ["GET", "/repos/o/r/contents/x", "repo:read"],
    ["DELETE", "/repos/o/r", "repo:delete"],
    ["POST", "/repos/o/r/pulls", "pr:create"],
    ["GET", "/repos/o/r/pulls", "pr:read"],
    ["GET", "/repos/o/r/pulls/5", "pr:read"],
    ["PATCH", "/repos/o/r/pulls/5", "pr:update"],
    ["PUT", "/repos/o/r/pulls/5/merge", "pr:merge"],
    ["POST", "/repos/o/r/issues/5/comments", "pr:comment"],
    ["POST", "/repos/o/r/pulls/5/comments", "pr:comment"],
    ["POST", "/repos/o/r/issues", "issue:create"],
    ["GET", "/repos/o/r/issues", "issue:read"],
    ["GET", "/repos/o/r/issues/5", "issue:read"],
    ["PATCH", "/repos/o/r/issues/5", "issue:update"],
    ["GET", "/repos/o/r/actions/runs", "actions:read"],
    ["POST", "/repos/o/r/actions/workflows/1/dispatches", "actions:write"],
    ["DELETE", "/repos/o/r/actions/runs/9", "actions:write"],
    ["PUT", "/repos/o/r/contents/file.txt", "repo:write"],
    ["GET", "/user", "user:read"],
    ["GET", "/user/repos", "user:read"],
    ["GET", "/orgs/acme", "org:read"],
    ["GET", "/search/code", "search:read"],
    // fallbacks
    ["GET", "/unmapped/endpoint", "api:read"],
    ["POST", "/unmapped/endpoint", "api:write"],
    // merging without a PR is still merging
    ["POST", "/repos/o/r/merges", "pr:merge"],
    // CI by every door: the files, the triggers, the results
    ["PUT", "/repos/o/r/contents/.github/workflows/ci.yml", "actions:write"],
    ["DELETE", "/repos/o/r/contents/.github/workflows/ci.yml", "actions:write"],
    ["PUT", "/repos/o/r/contents/.github/actions/x/action.yml", "actions:write"],
    ["PUT", "/repos/o/r/contents/docs/.github/workflows/ci.yml", "repo:write"],
    ["POST", "/repos/o/r/dispatches", "actions:write"],
    ["POST", "/repos/o/r/deployments", "actions:write"],
    ["POST", "/repos/o/r/statuses/abc", "actions:write"],
    ["PATCH", "/repos/o/r/check-runs/4", "actions:write"],
    // who can reach the repository, and what protects it
    ["PATCH", "/repos/o/r", "admin:write"],
    ["POST", "/repos/o/r", "admin:write"],
    ["POST", "/repos/o/r/transfer", "admin:write"],
    ["POST", "/repos/o/r/hooks", "admin:write"],
    ["DELETE", "/repos/o/r/hooks/1", "admin:write"],
    ["POST", "/repos/o/r/keys", "admin:write"],
    ["PUT", "/repos/o/r/collaborators/x", "admin:write"],
    ["PUT", "/repos/o/r/rulesets/1", "admin:write"],
    ["DELETE", "/repos/o/r/branches/main/protection", "admin:write"],
    ["PUT", "/repos/o/r/branches/feat/x/protection", "admin:write"],
    ["POST", "/repos/o/r/branches/main/rename", "admin:write"],
    ["PUT", "/repos/o/r/environments/prod", "admin:write"],
    // gone for good
    ["DELETE", "/repos/o/r/git/refs/heads/main", "data:delete"],
    ["DELETE", "/repos/o/r/releases/1", "data:delete"],
    ["DELETE", "/repos/o/r/issues/comments/1", "data:delete"],
    // ...and what can be put straight back
    ["DELETE", "/repos/o/r/contents/a.txt", "repo:write"],
    ["DELETE", "/repos/o/r/issues/1/labels/bug", "repo:write"],
    ["DELETE", "/repos/o/r/issues/1/lock", "repo:write"],
    ["DELETE", "/repos/o/r/pulls/1/requested_reviewers", "repo:write"],
    ["DELETE", "/repos/o/r/issues/comments/1/reactions/2", "repo:write"],
    // POST is GitHub's other spelling of PATCH
    ["POST", "/repos/o/r/pulls/5", "pr:update"],
    ["POST", "/repos/o/r/issues/5", "issue:update"],
  ];

  for (const [method, path, action] of cases) {
    test(`${method} ${path} => ${action}`, () => {
      expect(actionOf(method, path)).toBe(action);
    });
  }

  test("unsupported HTTP method is rejected (fail closed)", () => {
    const out = githubAdapter.map(req("TRACE", "/repos/o/r"));
    expect(isUnsupported(out)).toBe(true);
  });

  test("mapping carries a log-safe target + label", () => {
    const out = githubAdapter.map(req("GET", "/repos/o/r"));
    if (isUnsupported(out)) throw new Error("unexpected");
    expect(out.target).toBe("/repos/o/r");
    expect(out.label).toBe("GET");
  });
});

describe("github action vocabulary", () => {
  test("contains every canonical action the rule table can produce", () => {
    expect(GITHUB_ACTIONS).toEqual(expect.arrayContaining([
      "repo:delete", "repo:read", "repo:write",
      "pr:merge", "pr:create", "pr:update", "pr:comment", "pr:read",
      "issue:create", "issue:update", "issue:read",
      "actions:read", "actions:write",
      "user:read", "org:read", "search:read",
      "api:read", "api:write",
    ]));
  });

  test("has no duplicates", () => {
    expect(new Set(GITHUB_ACTIONS).size).toBe(GITHUB_ACTIONS.length);
  });
});

/**
 * The precise rules are `$`-anchored; the coarse fallbacks are not. So a
 * spelling the anchored rule misses lands on a fallback with a cheaper name —
 * and a policy that explicitly denies `repo:delete` never sees a repo:delete.
 */
describe("github: slash spellings cannot buy an action a cheaper name", () => {
  function act(method: string, path: string): string {
    const out = githubAdapter.map(req(method, path));
    if (isUnsupported(out)) throw new Error(out.unsupported);
    return out.actions[0]!;
  }

  test("a trailing slash is still repo:delete", () => {
    expect(act("DELETE", "/repos/acme/api")).toBe("repo:delete");
    expect(act("DELETE", "/repos/acme/api/")).toBe("repo:delete");
    expect(act("DELETE", "/repos/acme/api///")).toBe("repo:delete");
  });

  test("a trailing slash is still pr:merge", () => {
    expect(act("PUT", "/repos/acme/api/pulls/7/merge")).toBe("pr:merge");
    expect(act("PUT", "/repos/acme/api/pulls/7/merge/")).toBe("pr:merge");
  });

  test("doubled slashes do not hide an action", () => {
    expect(act("DELETE", "/repos//acme//api")).toBe("repo:delete");
    expect(act("PUT", "/repos/acme/api//pulls//7//merge")).toBe("pr:merge");
  });

  test("normalizing does not invent a repo route out of a bare slash", () => {
    expect(act("GET", "/")).toBe("api:read");
    expect(act("POST", "/")).toBe("api:write");
    expect(act("POST", "///")).toBe("api:write");
  });

  test("ordinary paths are unchanged", () => {
    expect(act("GET", "/repos/acme/api/pulls/7")).toBe("pr:read");
    expect(act("POST", "/repos/acme/api/issues")).toBe("issue:create");
    expect(act("GET", "/user")).toBe("user:read");
  });
});

describe("github: the body decides where GitHub puts the danger in the body", () => {
  function act(method: string, path: string, body: string, query = ""): string {
    const out = githubAdapter.map({
      method, path, query, body: new TextEncoder().encode(body), contentType: "application/json",
    });
    if (isUnsupported(out)) throw new Error(out.unsupported);
    return out.actions[0]!;
  }
  const ref = "/repos/o/r/git/refs/heads/main";
  const reviews = "/repos/o/r/pulls/1/reviews";
  const trees = "/repos/o/r/git/trees";
  const cases: Array<[name: string, got: () => string, want: string]> = [
    ["fast-forward", () => act("PATCH", ref, `{"sha":"a"}`), "repo:write"],
    ["force: false", () => act("PATCH", ref, `{"sha":"a","force":false}`), "repo:write"],
    ["force push", () => act("PATCH", ref, `{"sha":"a","force":true}`), "data:delete"],
    ["force push as a string", () => act("PATCH", ref, `{"force":"true"}`), "data:delete"],
    ["force push via POST", () => act("POST", ref, `{"force":true}`), "data:delete"],
    ["force push in the query", () => act("PATCH", ref, `{"sha":"a"}`, "force=true"), "data:delete"],
    ["unreadable ref body", () => act("PATCH", ref, `force=true`), "data:delete"],
    ["commenting review", () => act("POST", reviews, `{"event":"COMMENT"}`), "repo:write"],
    ["pending review", () => act("POST", reviews, ``), "repo:write"],
    ["approving review", () => act("POST", reviews, `{"event":"APPROVE"}`), "pr:approve"],
    ["approving a pending review", () => act("POST", `${reviews}/9/events`, `{"event":"approve"}`), "pr:approve"],
    ["unreadable review body", () => act("POST", reviews, `[`), "pr:approve"],
    ["ordinary tree", () => act("POST", trees, `{"tree":[{"path":"src/a.ts"}]}`), "repo:write"],
    ["issue template tree", () => act("POST", trees, `{"tree":[{"path":".github/CODEOWNERS"}]}`), "repo:write"],
    ["workflow in a tree", () => act("POST", trees, `{"tree":[{"path":".github/workflows/x.yml"}]}`), "actions:write"],
    ["mounted .github tree", () => act("POST", trees, `{"tree":[{"path":".github","sha":"a"}]}`), "actions:write"],
    ["tree without a readable list", () => act("POST", trees, `{"tree":{}}`), "actions:write"],
  ];
  for (const [name, got, want] of cases) test(`${name} => ${want}`, () => expect(got()).toBe(want));
});

describe("github: an encoded path cannot buy a cheaper name or dodge a target", () => {
  test("percent-escapes classify as what the upstream will route", () => {
    expect(actionOf("PUT", "/repos/o/r/pulls/1/%6derge")).toBe("pr:merge");
    expect(actionOf("PUT", "/repos/o/r/contents/%2Egithub/workflows/x.yml")).toBe("actions:write");
  });

  test("target globs see the canonical path; the display label stays as sent", () => {
    const out = githubAdapter.map(req("GET", "/repos//acme/pro%64/"));
    if (isUnsupported(out)) throw new Error(out.unsupported);
    expect(out.targets).toEqual(["/repos/acme/prod"]);
    expect(out.target).toBe("/repos//acme/pro%64/");
  });

  for (const path of ["/repos/o/r%2F..%2Fsecret", "/repos/o/%zz", "/repos/o/r/contents/a%0Ab", "/repos/o/r/%1b[2J"]) {
    test(`refused: ${path}`, () => expect(isUnsupported(githubAdapter.map(req("GET", path)))).toBe(true));
  }

  test("a form body cannot override the method", () => {
    const form = (body: string) =>
      githubAdapter.map({
        method: "POST", path: "/repos/o/r/issues", query: "",
        body: new TextEncoder().encode(body), contentType: "application/x-www-form-urlencoded",
      });
    expect(isUnsupported(form("_method=DELETE"))).toBe(true);
    // curl -d sends JSON under this content type by default; that must still work.
    expect(isUnsupported(form(`{"title":"hi"}`))).toBe(false);
  });
});
