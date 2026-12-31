import { NextResponse } from "next/server";
import type { NextRequest } from "next/server";

const LOOPBACK = new Set(["localhost", "127.0.0.1", "[::1]"]);

/** Extra names this console is reached by, for anyone who put it behind their
 *  own front door: `GRENZ_CONSOLE_HOSTS=grenz.internal,10.0.0.5`. */
const EXTRA = new Set(
  (process.env.GRENZ_CONSOLE_HOSTS ?? "")
    .split(",")
    .map((h) => h.trim().toLowerCase())
    .filter(Boolean),
);

function knownHost(host: string | null): boolean {
  const name = (host ?? "").toLowerCase().replace(/:\d+$/, "");
  return LOOPBACK.has(name) || EXTRA.has(name);
}

/**
 * Guard the admin-backed `/api/*` routes.
 *
 * These routes forward to the proxy's admin API with the admin token injected
 * server-side, so they must not become a cross-site confused deputy. Browsers
 * attach `Sec-Fetch-Site`; a cross-site request (e.g. a malicious page the
 * operator visits POSTing to 127.0.0.1) is rejected. Same-origin requests from
 * the console page pass. Non-browser callers (no `Sec-Fetch-Site`) are allowed —
 * for those the loopback bind is the trust boundary (see console/README.md).
 *
 * That check alone is not enough. A page can point its own domain name at
 * 127.0.0.1 after it loads (DNS rebinding), and the browser then calls its
 * requests here same-origin. The Host header still carries the page's name, so
 * only names this console is meant to have are answered.
 *
 * Named `proxy` per Next.js 16's file convention (the old `middleware.ts` name is
 * deprecated); behavior is unchanged.
 */
export function proxy(req: NextRequest): NextResponse {
  if (!knownHost(req.headers.get("host"))) {
    return NextResponse.json({ error: "unknown_host" }, { status: 421 });
  }
  const site = req.headers.get("sec-fetch-site");
  if (site && site !== "same-origin" && site !== "none") {
    return NextResponse.json({ error: "cross_site_blocked" }, { status: 403 });
  }
  return NextResponse.next();
}

export const config = { matcher: "/api/:path*" };
