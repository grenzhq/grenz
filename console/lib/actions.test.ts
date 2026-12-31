import { expect, test } from "bun:test";
import { describeRequest } from "./actions.ts";

const cases: ReadonlyArray<readonly [method: string, action: string, target: string, phrase: string]> = [
  ["PUT", "pr:merge", "/repos/acme/web/pulls/12/merge", "merge pull request #12 in acme/web"],
  ["POST", "pr:merge", "/repos/acme/web/merges", "merge into a branch"],
  ["DELETE", "data:delete", "/repos/acme/web/git/refs/heads/feat/login", "delete the branch feat/login in acme/web"],
  // Same action, very different thing to say yes to.
  ["PATCH", "data:delete", "/repos/acme/web/git/refs/heads/main", "force-push over main in acme/web"],
  ["DELETE", "repo:delete", "/repos/acme/web", "delete the repository acme/web"],
  ["exec", "exec:git", "git push origin main", "push main to origin"],
  // A forced push must not read like an ordinary one.
  ["exec", "exec:git", "git push --force origin main", "run git push"],
  ["POST", "call:create_issue", "", "use the create_issue tool"],
  ["POST", "something:new", "", "do something:new"],
];

for (const [method, action, target, phrase] of cases) {
  test(`${method} ${action} ${target}`, () => {
    expect(describeRequest(action, target, method).phrase).toBe(phrase);
  });
}

test("a tagged action is described without its tag, and says why it was held", () => {
  const d = describeRequest("pr:merge [first_use]", "/repos/acme/web/pulls/3/merge", "PUT");
  expect(d.action).toBe("pr:merge");
  expect(d.phrase).toBe("merge pull request #3 in acme/web");
  expect(d.because).toBe("It has never done this before.");
});

test("a tag this console does not know is shown, not swallowed", () => {
  expect(describeRequest("pr:merge [brand_new]", "", "PUT").because).toBe("brand_new");
});

test("only deletes are marked hard to undo", () => {
  expect(describeRequest("data:delete", "/x", "DELETE").permanent).toBe(true);
  expect(describeRequest("pr:comment", "/x", "POST").permanent).toBe(false);
});
