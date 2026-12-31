/**
 * GitHub REST adapter: map (method, path) onto a normalized action.
 *
 * This is a v0 action taxonomy, ordered most-specific-first. It is deliberately
 * conservative: anything it cannot classify precisely falls back to a coarse
 * `repo:read` / `repo:write` / `api:read` / `api:write`, so that a policy which
 * only grants specific actions still fails closed on the long tail of endpoints.
 *
 * Coarse is only safe when the coarse name is no cheaper than the real one.
 * `repo:write` reads as "edits a file", so nothing that merges, deletes, runs CI
 * or changes who can reach the repository may land there: `grenz protect` allows
 * `repo:write` outright, and whatever hides inside it goes out unasked. Those
 * calls have their own names below. Where GitHub puts the dangerous part in the
 * body (a force-push, an approving review, a workflow file in a tree), the body
 * decides, and a body that cannot be read counts as the dangerous case.
 *
 * The taxonomy seeds the shared policy graph; extend the table, don't special-
 * case call sites.
 */
import type { AdapterOutcome, AdapterRequest, UpstreamAdapter } from "./types.ts";

interface Rule {
  readonly methods: readonly string[];
  readonly re: RegExp;
  readonly action: string;
  /** When present, the rule applies only if the request also passes this. */
  readonly when?: (req: AdapterRequest) => boolean;
}

/** The request body as JSON, or `null` when it is not a readable JSON object. */
function jsonObject(body: Uint8Array): Record<string, unknown> | null {
  try {
    const parsed: unknown = JSON.parse(new TextDecoder().decode(body));
    return parsed !== null && typeof parsed === "object" && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : null;
  } catch {
    return null;
  }
}

/**
 * True unless the request provably does NOT carry a risky `field`. GitHub also
 * reads parameters from the query string, so a field that appears there counts
 * as risky without being parsed.
 */
function bodyRisk(field: string, risky: (value: unknown) => boolean): (req: AdapterRequest) => boolean {
  return (req) => {
    if (new URLSearchParams(req.query).has(field)) return true;
    if (req.body.byteLength === 0) return false;
    const body = jsonObject(req.body);
    return body === null || risky(body[field]);
  };
}

const forcesRef = bodyRisk("force", (v) => v !== undefined && v !== false);
const approvesPull = bodyRisk("event", (v) => typeof v === "string" && v.toUpperCase() === "APPROVE");
/** A tree that writes workflow files, or mounts a prebuilt `.github` directory. */
const treeTouchesCi = bodyRisk(
  "tree",
  (v) =>
    v !== undefined &&
    (!Array.isArray(v) ||
      v.some((entry: unknown) => {
        const path = entry !== null && typeof entry === "object" && "path" in entry ? entry.path : null;
        return typeof path !== "string" || /^\/*\.github(\/*$|\/+(workflows|actions)(\/|$))/i.test(path);
      })),
);

const ANY = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"] as const;
const WRITE = ["POST", "PUT", "PATCH", "DELETE"] as const;
// Rules for an edit list POST beside PATCH: GitHub accepts either for updates.

// Ordered: first match wins. Keep specific/destructive rules above general ones.
const RULES: readonly Rule[] = [
  // Repository lifecycle
  { methods: ["DELETE"], re: /^\/repos\/[^/]+\/[^/]+$/, action: "repo:delete" },

  // GitHub Actions (CI) — treated as a single high-risk surface
  { methods: ["GET"], re: /^\/repos\/[^/]+\/[^/]+\/actions(\/.*)?$/, action: "actions:read" },
  { methods: [...WRITE], re: /^\/repos\/[^/]+\/[^/]+\/actions(\/.*)?$/, action: "actions:write" },
  // ...and everything else that starts CI, changes what it runs, or reports its
  // result (a forged green check is as good as a passing one).
  {
    methods: [...WRITE],
    re: /^\/repos\/[^/]+\/[^/]+\/(dispatches|deployments|statuses|check-runs|check-suites)(\/.*)?$/,
    action: "actions:write",
  },
  {
    methods: [...WRITE],
    re: /^\/repos\/[^/]+\/[^/]+\/contents\/\.github\/(workflows|actions)(\/.*)?$/i,
    action: "actions:write",
  },
  { methods: ["POST"], re: /^\/repos\/[^/]+\/[^/]+\/git\/trees$/, action: "actions:write", when: treeTouchesCi },

  // Who can reach the repository and what protects it: settings, visibility,
  // access, keys, webhooks, branch rules. Named outside `repo:` on purpose, so
  // an existing `repo:*` allow does not quietly start covering it.
  { methods: ["PATCH", "POST"], re: /^\/repos\/[^/]+\/[^/]+$/, action: "admin:write" },
  {
    methods: [...WRITE],
    re: /^\/repos\/[^/]+\/[^/]+\/(transfer|hooks|keys|collaborators|invitations|rulesets|environments|pages|autolinks|properties|interaction-limits|dependabot|codespaces|code-scanning|secret-scanning|vulnerability-alerts|automated-security-fixes|private-vulnerability-reporting|immutable-releases|tags\/protection)(\/.*)?$/,
    action: "admin:write",
  },
  { methods: [...WRITE], re: /^\/repos\/[^/]+\/[^/]+\/branches\/.+\/(protection(\/.*)?|rename)$/, action: "admin:write" },

  // Pull requests
  { methods: ["PUT"], re: /^\/repos\/[^/]+\/[^/]+\/pulls\/\d+\/merge$/, action: "pr:merge" },
  // Merging one branch into another lands the same commits with no PR at all.
  { methods: ["POST"], re: /^\/repos\/[^/]+\/[^/]+\/merges$/, action: "pr:merge" },
  {
    methods: ["POST"],
    re: /^\/repos\/[^/]+\/[^/]+\/pulls\/\d+\/reviews(\/\d+\/events)?$/,
    action: "pr:approve",
    when: approvesPull,
  },
  { methods: ["POST"], re: /^\/repos\/[^/]+\/[^/]+\/pulls$/, action: "pr:create" },
  { methods: ["PATCH", "POST"], re: /^\/repos\/[^/]+\/[^/]+\/pulls\/\d+$/, action: "pr:update" },
  // Review + issue comments (PRs are issues in the REST API) -> pr:comment
  {
    methods: ["POST"],
    re: /^\/repos\/[^/]+\/[^/]+\/(issues|pulls)\/\d+\/comments$/,
    action: "pr:comment",
  },
  { methods: ["GET"], re: /^\/repos\/[^/]+\/[^/]+\/pulls(\/.*)?$/, action: "pr:read" },

  // Issues
  { methods: ["POST"], re: /^\/repos\/[^/]+\/[^/]+\/issues$/, action: "issue:create" },
  { methods: ["PATCH", "POST"], re: /^\/repos\/[^/]+\/[^/]+\/issues\/\d+$/, action: "issue:update" },
  { methods: ["GET"], re: /^\/repos\/[^/]+\/[^/]+\/issues(\/.*)?$/, action: "issue:read" },

  // Gone for good: branches and tags, commits a force-push orphans, releases,
  // comments. Deleting a FILE is excluded (git keeps it), as is taking off a
  // label, assignee, reaction or review request, which can be put straight back.
  { methods: ["PATCH", "POST"], re: /^\/repos\/[^/]+\/[^/]+\/git\/refs\/.+$/, action: "data:delete", when: forcesRef },
  {
    methods: ["DELETE"],
    re: /^\/repos\/[^/]+\/[^/]+\/(?!contents\/|subscription$|issues\/\d+\/(labels|assignees|lock|sub_issue)|pulls\/\d+\/requested_reviewers$|.*\/reactions\/\d+$).+$/,
    action: "data:delete",
  },

  // Contents and everything else that git history can undo
  { methods: ["PUT", "POST", "PATCH", "DELETE"], re: /^\/repos\/[^/]+\/[^/]+\/contents\//, action: "repo:write" },

  // Generic repo-scoped fallbacks
  { methods: ["GET", "HEAD"], re: /^\/repos\/[^/]+\/[^/]+(\/.*)?$/, action: "repo:read" },
  { methods: [...WRITE], re: /^\/repos\/[^/]+\/[^/]+(\/.*)?$/, action: "repo:write" },

  // User / org / search read surfaces
  { methods: ["GET", "HEAD"], re: /^\/user(\/.*)?$/, action: "user:read" },
  { methods: ["GET", "HEAD"], re: /^\/orgs\//, action: "org:read" },
  { methods: ["GET", "HEAD"], re: /^\/search\//, action: "search:read" },
];

/**
 * Every distinct canonical action this rule table can produce, including the
 * two coarse fallbacks. Derived, not hand-maintained, so it can never drift
 * from the actual classifier.
 */
export const GITHUB_ACTIONS: readonly string[] = Array.from(
  new Set([...RULES.map((r) => r.action), "api:read", "api:write"]),
);

/**
 * The path the rules and target globs are matched against, or `null` when no
 * single reading of it can be trusted.
 *
 * Percent-escapes are decoded once, as the upstream's router will: left alone,
 * `/pulls/1/%6derge` misses the `pr:merge` rule and goes out as `repo:write`,
 * and `/repos/acme/pro%64` walks around a deny scoped to `/repos/acme/prod`.
 *
 * Repeated and trailing slashes are removed, because the precise rules are
 * `$`-anchored and the coarse fallbacks are not: `DELETE /repos/o/r/` would miss
 * `repo:delete` and land on something cheaper. Whether GitHub itself honours
 * that spelling is not the point — Grenz has to be right about the decision it
 * makes, and "the upstream probably 404s it" is not a control we own.
 *
 * Refused outright: a malformed escape, a `.`/`..` segment that only appears
 * after decoding (the URL parser already resolved the plain ones), and control
 * characters, which no real path has and which would reach terminals and logs.
 *
 * The request forwards byte-for-byte as sent; this copy is for matching only.
 */
function canonicalPath(path: string): string | null {
  let decoded: string;
  try {
    decoded = decodeURIComponent(path);
  } catch {
    return null;
  }
  if (/[\u0000-\u001f\u007f]/.test(decoded)) return null;
  if (decoded.split("/").some((segment) => segment === "." || segment === "..")) return null;
  const collapsed = decoded.replace(/\/{2,}/g, "/").replace(/\/+$/, "");
  return collapsed === "" ? "/" : collapsed;
}

/** `_method=DELETE` in a form body turns a POST into something else upstream. */
function overridesMethod(req: AdapterRequest): boolean {
  if (!req.contentType?.includes("application/x-www-form-urlencoded")) return false;
  return new URLSearchParams(new TextDecoder().decode(req.body)).has("_method");
}

function classify(req: AdapterRequest, path: string): string {
  for (const rule of RULES) {
    if (rule.methods.includes(req.method) && rule.re.test(path) && (rule.when?.(req) ?? true)) {
      return rule.action;
    }
  }
  // Total fallback keyed only on method safety. Read vs. write, nothing else.
  return req.method === "GET" || req.method === "HEAD" ? "api:read" : "api:write";
}

export const githubAdapter: UpstreamAdapter = {
  type: "github",
  map(req: AdapterRequest): AdapterOutcome {
    if (!ANY.includes(req.method as (typeof ANY)[number])) {
      return { unsupported: `unsupported HTTP method: ${req.method}` };
    }
    if (overridesMethod(req)) return { unsupported: "method override in form body" };
    const path = canonicalPath(req.path);
    if (path === null) return { unsupported: "ambiguous request path" };
    return { actions: [classify(req, path)], targets: [path], target: req.path, label: req.method };
  },
};
