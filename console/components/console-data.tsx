"use client";

/**
 * One poller for the whole console.
 *
 * Every screen reads the same admin snapshot — the sidebar wants the pending
 * count, Overview wants all of it, Requests wants the log — so polling once at
 * the shell and sharing it through context keeps the proxy hit at one round of
 * requests per interval no matter how many panels are mounted.
 *
 * Two speeds: what a person is waiting on (approvals, the log) is read often;
 * what only drifts (budgets, risk, reach) is read rarely.
 */

import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from "react";
import type {
  AgentBudget,
  AgentRisk,
  Approval,
  BlastRadius,
  FirewallEvent,
  RequestRow,
  Summary,
} from "@/lib/types";

const FAST_MS = 2000;
/** Slow reads happen once per this many fast ones. */
const SLOW_EVERY = 4;
const PAGE = 100;
/** Rows kept in memory. Past this, the oldest fall off the end. */
const MAX_ROWS = 2000;

/** Why the console cannot show anything, in terms of what to do about it. */
export type Problem = "unreachable" | "not_grenz" | "unauthorized" | "failed";

class ApiError extends Error {
  constructor(readonly problem: Problem) {
    super(problem);
  }
}

async function getJson<T>(url: string): Promise<T> {
  let res: Response;
  try {
    res = await fetch(url, { cache: "no-store" });
  } catch {
    throw new ApiError("unreachable");
  }
  if (res.ok) return (await res.json()) as T;
  throw new ApiError(
    res.status === 502 ? "unreachable"
    : res.status === 504 ? "not_grenz"
    : res.status === 401 || res.status === 403 ? "unauthorized"
    : "failed",
  );
}

/** Newest-first rows with a fresh page folded in. If the page does not reach
 *  back to what we hold, rows are missing in between, so start over from it. */
function mergeNewest(held: RequestRow[], page: RequestRow[]): RequestRow[] {
  const newestHeld = held[0]?.id;
  if (newestHeld === undefined) return page;
  const added = page.filter((r) => r.id > newestHeld);
  if (added.length === 0) return page.length === 0 || page[0]!.id < newestHeld ? page : held;
  if (added.length === page.length) return page;
  return [...added, ...held].slice(0, MAX_ROWS);
}

export type DecideResult = "ok" | "needs_more" | "gone" | "forbidden" | "failed";

interface ConsoleData {
  /** False until the first complete read, so "none" is never shown for "not yet known". */
  ready: boolean;
  summary: Summary | null;
  requests: RequestRow[];
  approvals: Approval[];
  blast: BlastRadius | null;
  budgets: AgentBudget[];
  risk: AgentRisk[];
  firewall: FirewallEvent[];
  freshIds: ReadonlySet<number>;
  problem: Problem | null;
  decide: (id: string, action: "approve" | "deny") => Promise<DecideResult>;
  /** Fetch the page of requests before the oldest one held. Resolves false when there are none. */
  loadOlder: () => Promise<boolean>;
}

const Ctx = createContext<ConsoleData | null>(null);
const ClockCtx = createContext(0);

export function useConsole(): ConsoleData {
  const ctx = useContext(Ctx);
  if (!ctx) throw new Error("useConsole must be used inside <ConsoleDataProvider>");
  return ctx;
}

/** The current time, once a second. Apart from the data so that a ticking
 *  countdown re-renders the countdown and not the whole page. */
export function useNow(): number {
  return useContext(ClockCtx);
}

export function ConsoleDataProvider({ children }: { children: ReactNode }) {
  const [ready, setReady] = useState(false);
  const [summary, setSummary] = useState<Summary | null>(null);
  const [requests, setRequests] = useState<RequestRow[]>([]);
  const [approvals, setApprovals] = useState<Approval[]>([]);
  const [blast, setBlast] = useState<BlastRadius | null>(null);
  const [budgets, setBudgets] = useState<AgentBudget[]>([]);
  const [risk, setRisk] = useState<AgentRisk[]>([]);
  const [firewall, setFirewall] = useState<FirewallEvent[]>([]);
  const [freshIds, setFreshIds] = useState<ReadonlySet<number>>(new Set());
  const [problem, setProblem] = useState<Problem | null>(null);
  const [now, setNow] = useState(() => Date.now());
  // Highest firewall-event id seen so far, so a new arrival can pulse once.
  const seenMaxId = useRef(0);
  const inFlight = useRef(false);
  /** Until a slow read has succeeded, every round tries one. */
  const slowDue = useRef(true);
  const oldestId = useRef<number | null>(null);
  oldestId.current = requests.at(-1)?.id ?? null;

  const readFast = useCallback(async () => {
    const [s, r, a, fw] = await Promise.all([
      getJson<Summary>("/api/summary"),
      getJson<{ requests: RequestRow[] }>(`/api/requests?limit=${PAGE}`),
      getJson<{ approvals: Approval[] }>("/api/approvals"),
      getJson<{ events: FirewallEvent[] }>("/api/firewall"),
    ]);
    setSummary(s);
    setRequests((held) => mergeNewest(held, r.requests));
    setApprovals(a.approvals);
    setFirewall(fw.events);
    // Flag events newer than anything seen before — but never on first load,
    // so a page open doesn't pulse the whole backlog.
    const fresh = fw.events.filter((e) => e.id > seenMaxId.current).map((e) => e.id);
    if (seenMaxId.current > 0 && fresh.length > 0) setFreshIds(new Set(fresh));
    seenMaxId.current = Math.max(seenMaxId.current, ...fresh);
  }, []);

  const readSlow = useCallback(async () => {
    const [b, bu, ri] = await Promise.all([
      getJson<BlastRadius>("/api/blast-radius"),
      getJson<{ agents: AgentBudget[] }>("/api/budgets"),
      getJson<{ agents: AgentRisk[] }>("/api/risk"),
    ]);
    setBlast(b);
    setBudgets(bu.agents);
    setRisk(ri.agents);
  }, []);

  const poll = useCallback(
    async (slow: boolean) => {
      // A slow answer must not stack a second round on top of the first.
      if (inFlight.current) return;
      inFlight.current = true;
      try {
        await Promise.all([readFast(), slow ? readSlow() : null]);
        setProblem(null);
        if (slow) {
          slowDue.current = false;
          setReady(true);
        }
      } catch (err) {
        setProblem(err instanceof ApiError ? err.problem : "failed");
      } finally {
        inFlight.current = false;
      }
    },
    [readFast, readSlow],
  );

  useEffect(() => {
    // Poll only while the tab is visible. A backgrounded console has no viewer,
    // so hammering the proxy every few seconds is pure waste; pause on hide and
    // refresh immediately on return so the numbers are current when looked at.
    let timers: ReturnType<typeof setInterval>[] = [];
    let round = 0;
    const start = () => {
      if (timers.length > 0) return;
      const tick = () => void poll(round++ % SLOW_EVERY === 0 || slowDue.current);
      round = 0;
      setNow(Date.now());
      tick();
      timers = [setInterval(tick, FAST_MS), setInterval(() => setNow(Date.now()), 1000)];
    };
    const stop = () => {
      timers.forEach(clearInterval);
      timers = [];
    };
    const onVisibility = () => (document.visibilityState === "visible" ? start() : stop());
    onVisibility();
    document.addEventListener("visibilitychange", onVisibility);
    return () => {
      document.removeEventListener("visibilitychange", onVisibility);
      stop();
    };
  }, [poll]);

  // Let the "new event" pulse play once, then drop the flag.
  useEffect(() => {
    if (freshIds.size === 0) return;
    const t = setTimeout(() => setFreshIds(new Set()), 1600);
    return () => clearTimeout(t);
  }, [freshIds]);

  const decide = useCallback(
    async (id: string, action: "approve" | "deny"): Promise<DecideResult> => {
      let result: DecideResult;
      try {
        const res = await fetch(`/api/approvals/${encodeURIComponent(id)}/${action}`, { method: "POST" });
        const body = (await res.json().catch(() => ({}))) as { satisfied?: boolean };
        result =
          res.status === 404 ? "gone"
          : res.status === 401 || res.status === 403 ? "forbidden"
          : !res.ok ? "failed"
          : body.satisfied === false ? "needs_more"
          : "ok";
      } catch {
        return "failed";
      }
      // Settled either way, so take it off the queue now rather than leaving a
      // live-looking card up until the next read.
      if (result === "ok" || result === "gone") setApprovals((held) => held.filter((a) => a.id !== id));
      return result;
    },
    [],
  );

  const loadOlder = useCallback(async (): Promise<boolean> => {
    const before = oldestId.current;
    if (before === null) return false;
    const { requests: page } = await getJson<{ requests: RequestRow[] }>(
      `/api/requests?limit=${PAGE}&before=${before}`,
    );
    setRequests((held) => {
      const last = held.at(-1)?.id ?? Infinity;
      return [...held, ...page.filter((r) => r.id < last)];
    });
    return page.length === PAGE;
  }, []);

  // Held by id, shown by when the agent asked: a request that waited for an
  // answer is logged minutes after the ones it was asked alongside.
  const byTime = useMemo(() => [...requests].sort((a, b) => b.ts - a.ts || b.id - a.id), [requests]);

  const value = useMemo<ConsoleData>(
    () => ({
      ready, summary, requests: byTime, approvals, blast, budgets, risk, firewall, freshIds, problem, decide, loadOlder,
    }),
    [ready, summary, byTime, approvals, blast, budgets, risk, firewall, freshIds, problem, decide, loadOlder],
  );

  return (
    <Ctx.Provider value={value}>
      <ClockCtx.Provider value={now}>{children}</ClockCtx.Provider>
    </Ctx.Provider>
  );
}
