"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { Check, Copy } from "lucide-react";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Skeleton } from "@/components/ui/skeleton";
import { useNow } from "@/components/console-data";
import { DecisionBadge } from "@/components/decision-badge";
import { Notice, type Msg } from "@/components/notice";
import { EmptyNote, Page, PageHeader } from "@/components/page-header";
import { Panel } from "@/components/panel";
import { useModal } from "@/components/use-modal";
import { agoPhrase, duration } from "@/lib/format";
import { cn } from "@/lib/utils";

const DANGER = "border-deny/30 text-deny-foreground hover:bg-deny/10 hover:text-deny-foreground";

type Origin = "auto" | "manual";

interface AgentRow {
  id: string;
  revoked: boolean;
  local: boolean;
  fleet: boolean;
  reason?: string;
  ts?: number;
  origin?: Origin;
}
interface OtherRow {
  id: string;
  reason: string;
  ts: number;
  origin: Origin;
}
interface View {
  enabled: boolean;
  agents: AgentRow[];
  other: OtherRow[];
}
interface GrantRow {
  id: string;
  agent: string;
  actions: string[];
  reason: string;
  created_at: number;
  expires_at: number;
  revoked: boolean;
}

const POLL_MS = 2000;
const MINT = "__mint__"; // busy sentinel for the grant form

const TTL_PRESETS: Array<{ label: string; secs: number }> = [
  { label: "5 min", secs: 300 },
  { label: "15 min", secs: 900 },
  { label: "30 min", secs: 1800 },
  { label: "1 hour", secs: 3600 },
];

export default function AccessPage() {
  const [view, setView] = useState<View | null>(null);
  const [grants, setGrants] = useState<GrantRow[]>([]);
  const [busy, setBusy] = useState<string | null>(null);
  const [msg, setMsg] = useState<Msg | null>(null);
  const busyRef = useRef<string | null>(null);
  busyRef.current = busy;
  const { confirm, prompt, node: modalNode } = useModal();

  // Grant-form state.
  const [gAgent, setGAgent] = useState("");
  const [gActions, setGActions] = useState("");
  const [gTtl, setGTtl] = useState(900);
  const [gReason, setGReason] = useState("");

  // Add-agent state. `minted` holds the one-time token reveal (in memory only —
  // never persisted; cleared when the reveal closes).
  const [addingAgent, setAddingAgent] = useState(false);
  const [newAgentId, setNewAgentId] = useState("");
  const [minting, setMinting] = useState(false);
  const [minted, setMinted] = useState<{ id: string; token: string } | null>(null);
  const [copied, setCopied] = useState(false);

  const nowTick = useNow();

  const load = useCallback(async () => {
    try {
      // Revoking a grant mutates BOTH lists, so fetch them together — a
      // one-sided refetch would leave the page self-inconsistent for a tick.
      const [rRes, gRes] = await Promise.all([
        fetch("/api/revocations", { cache: "no-store" }),
        fetch("/api/grants", { cache: "no-store" }),
      ]);
      if (!rRes.ok) throw new Error(`http ${rRes.status}`);
      setView((await rRes.json()) as View);
      if (gRes.ok) setGrants(((await gRes.json()) as { grants: GrantRow[] }).grants ?? []);
    } catch {
      // The banner above every screen already says the proxy is not answering.
    }
  }, []);

  useEffect(() => {
    void load();
    const t = setInterval(() => {
      if (!busyRef.current) void load();
    }, POLL_MS);
    return () => clearInterval(t);
  }, [load]);

  // Revocation-endpoint actions (revoke agent, restore, end a grant early).
  const mutate = useCallback(
    async (id: string, init: RequestInit, describe: (body: Record<string, unknown>) => Msg) => {
      setBusy(id);
      setMsg(null);
      try {
        const res = await fetch(`/api/revocations/${encodeURIComponent(id)}`, {
          ...init,
          headers: { "content-type": "application/json", ...(init.headers ?? {}) },
        });
        const body = (await res.json().catch(() => ({}))) as Record<string, unknown>;
        if (res.ok) {
          setMsg(describe(body));
        } else if (res.status === 403) {
          setMsg({ kind: "err", text: "This console's token is not allowed to do that." });
        } else if (res.status === 409 && body.error === "revocations_disabled") {
          setMsg({ kind: "err", text: "This proxy was started without a place to record revocations." });
        } else {
          setMsg({ kind: "err", text: (body.error as string) ?? `Failed (${res.status}).` });
        }
      } catch {
        setMsg({ kind: "err", text: "Couldn't reach the proxy." });
      } finally {
        setBusy(null);
        await load();
      }
    },
    [load],
  );

  const revoke = async (id: string) => {
    const reason = await prompt({
      title: `Cut off ${id}?`,
      body: "Every request it makes is refused until you restore it.",
      fieldLabel: "Why (optional)",
      placeholder: "Merging the wrong branch",
      confirmLabel: "Cut off",
      tone: "danger",
    });
    if (reason === null) return; // Cancel aborts — never a default revoke.
    const r = reason.trim() || "manual";
    void mutate(id, { method: "POST", body: JSON.stringify({ reason: r }) }, () => ({
      kind: "ok",
      text: `${id} is cut off.`,
    }));
  };

  const restore = async (id: string) => {
    const ok = await confirm({
      title: `Restore ${id}?`,
      body: "It gets back what your rules allow, from its next request.",
      confirmLabel: "Restore",
    });
    if (!ok) return;
    void mutate(id, { method: "DELETE" }, (body) => {
      if (body.fleet_revoked === true) {
        return { kind: "warn", text: `You restored ${id}, but your organisation's signed list still cuts it off. It has to be restored there too.` };
      }
      if (body.removed === false) return { kind: "warn", text: `${id} was already restored.` };
      return { kind: "ok", text: `${id} restored.` };
    });
  };

  const revokeGrant = async (id: string, agent: string, actions: string[]) => {
    const ok = await confirm({
      title: "End this grant now?",
      body: (
        <>
          {agent} goes back to its ordinary rules for <span className="font-mono">{actions.join(", ")}</span>.
        </>
      ),
      confirmLabel: "End now",
      tone: "danger",
    });
    if (!ok) return;
    void mutate(id, { method: "POST", body: JSON.stringify({ reason: "grant ended from console" }) }, () => ({
      kind: "ok",
      text: `Ended. ${agent} is back to its ordinary rules.`,
    }));
  };

  const doMint = async (agent: string, actionsCsv: string, ttl: number, reason: string, requestedSecs: number) => {
    setBusy(MINT);
    setMsg(null);
    try {
      const res = await fetch("/api/grants", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ agent, actions: actionsCsv, ttl, reason }),
      });
      const body = (await res.json().catch(() => ({}))) as Record<string, unknown>;
      if (res.ok) {
        const exp = typeof body.expires_at === "number" ? body.expires_at : 0;
        const actualSecs = Math.max(0, Math.round((exp - Date.now()) / 1000));
        // Never echo the requested TTL — the proxy clamps silently. Report the
        // real granted duration from the response, and flag any clamp.
        const clamped = Math.abs(actualSecs - requestedSecs) > 30 ? `, the longest this proxy allows` : "";
        setMsg({ kind: "ok", text: `${agent} may do ${actionsCsv} for ${duration(actualSecs)}${clamped}.` });
        setGActions("");
        setGReason("");
      } else if (res.status === 403) {
        setMsg({ kind: "err", text: "This console's token is not allowed to grant access." });
      } else if (res.status === 409 && body.error === "grants_disabled") {
        setMsg({ kind: "err", text: "Temporary grants are turned off on this proxy." });
      } else if (res.status === 429) {
        setMsg({ kind: "err", text: "Too many grants are active. End one first." });
      } else if (res.status === 404) {
        setMsg({ kind: "err", text: `Unknown agent "${agent}".` });
      } else {
        setMsg({ kind: "err", text: (body.error as string) ?? `Failed (${res.status}).` });
      }
    } catch {
      setMsg({ kind: "err", text: "Couldn't reach the proxy." });
    } finally {
      setBusy(null);
      await load();
    }
  };

  const grant = async () => {
    const agent = gAgent.trim();
    const actionList = gActions.split(",").map((s) => s.trim()).filter(Boolean);
    if (!agent || actionList.length === 0 || !gReason.trim()) return;
    const ttlLabel = TTL_PRESETS.find((p) => p.secs === gTtl)?.label ?? `${gTtl}s`;
    const isRevoked = view?.agents.find((a) => a.id === agent)?.revoked ?? false;
    const facts = (
      <>
        {agent} may do <span className="font-mono">{actionList.join(", ")}</span> for {ttlLabel} without asking you.
        Anything your rules deny stays denied.
        {isRevoked && (
          <>
            {" "}
            <br />
            <span className="text-deny-foreground font-medium">
              {agent} is cut off, so this does nothing until you restore it.
            </span>
          </>
        )}
      </>
    );
    // A bare * / *:* matches every action — the dangerous misclick. Escalate to
    // a typed confirmation instead of a one-click OK.
    const wildcard = actionList.some((a) => a === "*" || a === "*:*");
    if (wildcard) {
      const typed = await prompt({
        title: "Grant every action?",
        body: (
          <>
            {facts}
            <br />
            <span className="text-deny-foreground font-medium">This covers every action your rules do not deny.</span>
          </>
        ),
        fieldLabel: `Type ${agent} to confirm`,
        placeholder: agent,
        requireMatch: agent,
        confirmLabel: "Grant everything",
        tone: "danger",
      });
      if (typed === null || typed.trim() !== agent) {
        setMsg({ kind: "warn", text: "Grant cancelled." });
        return;
      }
    } else if (!(await confirm({ title: `Give ${agent} more access?`, body: facts, confirmLabel: "Grant" }))) {
      return;
    }
    void doMint(agent, actionList.join(","), gTtl, gReason.trim(), gTtl);
  };

  const createAgent = async () => {
    const id = newAgentId.trim();
    if (!id) return;
    setMinting(true);
    setMsg(null);
    try {
      const res = await fetch("/api/agents", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ id }),
      });
      const body = (await res.json().catch(() => ({}))) as { id?: string; token?: string; error?: string };
      if (res.ok && body.token) {
        setMinted({ id: body.id ?? id, token: body.token });
        setCopied(false);
        setNewAgentId("");
        setAddingAgent(false);
        await load(); // the new agent shows up in the list + grant picker
      } else if (res.status === 401 || res.status === 403) {
        setMsg({ kind: "err", text: "This console's token is not allowed to add agents." });
      } else if (res.status === 409 && body.error === "agent_exists") {
        setMsg({ kind: "err", text: `An agent named "${id}" already exists.` });
      } else if (res.status === 409 && body.error === "agents_admin_disabled") {
        setMsg({ kind: "err", text: "Adding agents is turned off on this proxy." });
      } else if (res.status === 409 && body.error === "config_changed") {
        setMsg({ kind: "err", text: "grenz.yaml changed while this was being saved. Try again." });
      } else if (res.status === 400) {
        setMsg({ kind: "err", text: "Use lowercase letters, digits, - and _, starting with a letter or digit." });
      } else if (res.status === 404) {
        setMsg({ kind: "err", text: "This version of Grenz cannot add agents. Update it and restart." });
      } else {
        setMsg({ kind: "err", text: body.error ?? `Failed (${res.status}).` });
      }
    } catch {
      setMsg({ kind: "err", text: "Couldn’t reach the proxy." });
    } finally {
      setMinting(false);
    }
  };

  const copyToken = async () => {
    if (!minted) return;
    try {
      await navigator.clipboard.writeText(minted.token);
      setCopied(true);
    } catch {
      setMsg({ kind: "warn", text: "That did not copy. Select the token and copy it yourself." });
    }
  };

  const grantIds = new Set(grants.map((g) => g.id));
  // A grant revoked early is also a non-agent revocation; suppress its duplicate
  // in `other`: its Restore there would silently re-arm the still-live grant.
  const otherRows = (view?.other ?? []).filter((o) => !grantIds.has(o.id));

  return (
    <Page>
      <PageHeader title="Access">
        Cut an agent off, or give it more for a while. Both take effect on its next request.
      </PageHeader>

      {view && !view.enabled && (
        <Alert>
          <AlertTitle>Agents cannot be cut off from here.</AlertTitle>
          <AlertDescription>
            <p>This proxy was started without a place to record revocations.</p>
          </AlertDescription>
        </Alert>
      )}
      <Notice msg={msg} />

      {!view ? (
        <Skeleton className="h-[320px] w-full rounded-xl" />
      ) : (
        view.enabled && (
          <>
            <Panel
              title="Agents"
              action={
                <Button variant="outline" size="sm" className="-my-1" onClick={() => setAddingAgent((v) => !v)}>
                  {addingAgent ? "Cancel" : "Add agent"}
                </Button>
              }
            >
              {addingAgent && (
                <form
                  className="bg-card-inset flex flex-col gap-2 border-b px-[18px] py-4"
                  onSubmit={(e) => {
                    e.preventDefault();
                    void createAgent();
                  }}
                >
                  <Label htmlFor="new-agent" className="text-[12.5px]">
                    Name
                  </Label>
                  <div className="flex gap-2">
                    <Input
                      id="new-agent"
                      placeholder="ci-bot"
                      value={newAgentId}
                      autoFocus
                      onChange={(e) => setNewAgentId(e.target.value)}
                      className="h-8 max-w-[280px] text-[13px]"
                    />
                    <Button type="submit" className="h-8" disabled={minting || !newAgentId.trim()}>
                      {minting ? "Creating" : "Create"}
                    </Button>
                  </div>
                  <p className="text-muted-foreground text-[12.5px]">
                    You get a token for the agent, shown once. It works straight away.
                  </p>
                </form>
              )}

              {view.agents.length === 0 ? (
                <EmptyNote>No agents yet. Add one to get a token for it.</EmptyNote>
              ) : (
                view.agents.map((a) => (
                  <div
                    key={a.id}
                    className="border-border-soft flex min-h-[53px] flex-wrap items-center gap-x-4 gap-y-1 border-b px-[18px] py-2.5 text-[13px] last:border-b-0"
                  >
                    <span className="min-w-[120px] font-medium">{a.id}</span>
                    <DecisionBadge decision={a.revoked ? "deny" : "allow"}>{a.revoked ? "Cut off" : "Active"}</DecisionBadge>
                    <span className="text-muted-foreground order-last min-w-0 basis-full truncate text-[12.5px] sm:order-none sm:flex-1 sm:basis-0">
                      {a.local &&
                        [
                          a.origin === "auto" ? "Automatically" : "By you",
                          a.ts ? agoPhrase(a.ts, nowTick) : null,
                          a.reason && a.reason !== "manual" ? a.reason : null,
                        ]
                          .filter(Boolean)
                          .join(", ")}
                      {a.fleet && !a.local && "By your organisation's signed list"}
                    </span>
                    <span className="ml-auto">
                      {!a.revoked && (
                        <Button size="sm" variant="outline" className={DANGER} disabled={busy === a.id} onClick={() => void revoke(a.id)}>
                          Cut off
                        </Button>
                      )}
                      {a.local && (
                        <Button size="sm" variant="outline" disabled={busy === a.id} onClick={() => void restore(a.id)}>
                          Restore
                        </Button>
                      )}
                    </span>
                  </div>
                ))
              )}
            </Panel>

            <Panel
              title="Temporary grants"
              description="Lets an agent do more than its rules for a set time, without asking you each time. It never overrides a deny."
            >
              <form
                className="bg-card-inset grid grid-cols-1 gap-3 border-b px-[18px] py-4 sm:grid-cols-2 xl:grid-cols-[160px_minmax(0,1.3fr)_120px_minmax(0,1fr)_auto] xl:items-end"
                onSubmit={(e) => {
                  e.preventDefault();
                  void grant();
                }}
              >
                <Labelled label="Agent">
                  <Select value={gAgent} onValueChange={setGAgent}>
                    <SelectTrigger className="h-8 w-full" aria-label="Agent">
                      <SelectValue placeholder="Choose" />
                    </SelectTrigger>
                    <SelectContent>
                      {view.agents.map((a) => (
                        <SelectItem key={a.id} value={a.id}>
                          {a.id}
                          {a.revoked ? " (cut off)" : ""}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </Labelled>
                <Labelled label="May do" htmlFor="grant-actions">
                  <Input
                    id="grant-actions"
                    placeholder="pr:merge, repo:write"
                    value={gActions}
                    onChange={(e) => setGActions(e.target.value)}
                    className="h-8 font-mono text-[12.5px]"
                  />
                </Labelled>
                <Labelled label="For">
                  <Select value={String(gTtl)} onValueChange={(v) => setGTtl(Number(v))}>
                    <SelectTrigger className="h-8 w-full" aria-label="Duration">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {TTL_PRESETS.map((p) => (
                        <SelectItem key={p.secs} value={String(p.secs)}>
                          {p.label}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </Labelled>
                <Labelled label="Why" htmlFor="grant-reason">
                  <Input
                    id="grant-reason"
                    placeholder="Release day"
                    value={gReason}
                    onChange={(e) => setGReason(e.target.value)}
                    className="h-8 text-[13px]"
                  />
                </Labelled>
                <Button
                  type="submit"
                  className="h-8"
                  disabled={busy === MINT || !gAgent || !gActions.trim() || !gReason.trim()}
                >
                  {busy === MINT ? "Granting" : "Grant"}
                </Button>
              </form>

              {grants.length === 0 ? (
                <EmptyNote>No temporary grants.</EmptyNote>
              ) : (
                grants.map((g) => {
                  const remaining = Math.max(0, Math.round((g.expires_at - nowTick) / 1000));
                  const live = !g.revoked && remaining > 0;
                  return (
                    <div
                      key={g.id}
                      className="border-border-soft flex min-h-[53px] flex-wrap items-center gap-x-4 gap-y-1 border-b px-[18px] py-2.5 text-[13px] last:border-b-0"
                    >
                      <span className="min-w-[120px] font-medium">{g.agent}</span>
                      <span className="min-w-0 truncate font-mono text-[12px]">{g.actions.join(", ")}</span>
                      <span className="text-muted-foreground min-w-0 flex-1 truncate text-[12.5px]">{g.reason}</span>
                      <span className={cn("tabular-nums", live ? "text-held-foreground" : "text-muted-foreground")}>
                        {live ? `${duration(remaining)} left` : g.revoked ? "Ended early" : "Ended"}
                      </span>
                      {live && (
                        <Button
                          size="sm"
                          variant="outline"
                          className={DANGER}
                          disabled={busy === g.id}
                          onClick={() => void revokeGrant(g.id, g.agent, g.actions)}
                        >
                          End now
                        </Button>
                      )}
                    </div>
                  );
                })
              )}
            </Panel>

            {otherRows.length > 0 && (
              <Panel title="Also cut off" description="Single sessions and lent-out access, not whole agents.">
                {otherRows.map((o) => (
                  <div
                    key={o.id}
                    className="border-border-soft flex min-h-[53px] flex-wrap items-center gap-x-4 gap-y-1 border-b px-[18px] py-2.5 text-[13px] last:border-b-0"
                  >
                    <span className="font-mono text-[12px]">{o.id}</span>
                    <span className="text-muted-foreground min-w-0 flex-1 truncate text-[12.5px]">
                      {o.origin === "auto" ? "Automatically" : "By you"}, {agoPhrase(o.ts, nowTick)}
                      {o.reason && o.reason !== "manual" && `, ${o.reason}`}
                    </span>
                    <Button size="sm" variant="outline" disabled={busy === o.id} onClick={() => void restore(o.id)}>
                      Restore
                    </Button>
                  </div>
                ))}
              </Panel>
            )}
          </>
        )
      )}
      {modalNode}

      {/* Deliberately not dismissable by scrim or Esc — the token is shown once,
          so closing is an explicit "Done" rather than something you can do by
          accident before copying it. */}
      <Dialog open={minted !== null}>
        <DialogContent
          showCloseButton={false}
          onEscapeKeyDown={(e) => e.preventDefault()}
          onInteractOutside={(e) => e.preventDefault()}
          className="sm:max-w-[520px]"
        >
          <DialogHeader>
            <DialogTitle>{minted?.id} is ready</DialogTitle>
            <DialogDescription>
              Copy its token now. You will not see it again. Set it as <code className="font-mono">GRENZ_TOKEN</code> where
              the agent runs.
            </DialogDescription>
          </DialogHeader>
          <div className="bg-card-inset flex items-center gap-2 rounded-lg border p-2">
            <code className="min-w-0 flex-1 font-mono text-[12px] break-all">{minted?.token}</code>
            <Button size="sm" variant="outline" className="shrink-0" onClick={() => void copyToken()}>
              {copied ? <Check className="size-3.5" /> : <Copy className="size-3.5" />}
              {copied ? "Copied" : "Copy"}
            </Button>
          </div>
          <DialogFooter>
            <Button onClick={() => setMinted(null)}>Done</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </Page>
  );
}

function Labelled({ label, htmlFor, children }: { label: string; htmlFor?: string; children: React.ReactNode }) {
  return (
    <div className="flex min-w-0 flex-col gap-1.5">
      <Label htmlFor={htmlFor} className="text-[12.5px]">
        {label}
      </Label>
      {children}
    </div>
  );
}
