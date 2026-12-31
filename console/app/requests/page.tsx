"use client";

import { Suspense, useEffect, useMemo, useRef, useState } from "react";
import { useSearchParams } from "next/navigation";
import { Search, X } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Sheet, SheetContent, SheetDescription, SheetTitle } from "@/components/ui/sheet";
import { useConsole } from "@/components/console-data";
import { PageHeader } from "@/components/page-header";
import { RequestDetail } from "@/components/request-detail";
import { RequestsTable } from "@/components/requests-table";
import { useMediaQuery } from "@/components/use-media-query";
import { useSteadyRows } from "@/components/use-steady-rows";
import { formatCount } from "@/lib/format";
import { reasonText } from "@/lib/reasons";
import type { RequestRow } from "@/lib/types";
import { cn } from "@/lib/utils";

const DECISIONS = new Set(["allow", "deny", "require_approval"]);

export default function RequestsPage() {
  return (
    <Suspense>
      <Requests />
    </Suspense>
  );
}

function matches(r: RequestRow, words: readonly string[]): boolean {
  const text =
    `${r.tool}:${r.action} ${r.target} ${r.agentId} ${r.reason} ${reasonText(r.reason).short}`.toLowerCase();
  return words.every((w) => text.includes(w));
}

function Requests() {
  const params = useSearchParams();
  const { requests, ready, loadOlder } = useConsole();
  const wide = useMediaQuery("(min-width: 80rem)");
  // Links from other screens arrive here already filtered or with a row open.
  const [selectedId, setSelectedId] = useState<number | null>(() => Number(params.get("id")) || null);
  const [query, setQuery] = useState(() => params.get("q") ?? "");
  const [decision, setDecision] = useState(() => {
    const d = params.get("decision");
    return d && DECISIONS.has(d) ? d : "all";
  });
  const [agent, setAgent] = useState(() => params.get("agent") ?? "all");
  const [scrolled, setScrolled] = useState(false);
  const list = useRef<HTMLDivElement>(null);
  const [loading, setLoading] = useState(false);
  const [atStart, setAtStart] = useState(false);
  const [loadFailed, setLoadFailed] = useState(false);

  const agents = useMemo(() => {
    const seen = new Set(requests.map((r) => r.agentId));
    if (agent !== "all") seen.add(agent);
    return [...seen].sort();
  }, [requests, agent]);

  const filtered = useMemo(() => {
    const words = query.toLowerCase().split(/\s+/).filter(Boolean);
    return requests.filter(
      (r) =>
        (decision === "all" || r.decision === decision) &&
        (agent === "all" || r.agentId === agent) &&
        matches(r, words),
    );
  }, [requests, query, decision, agent]);

  const steady = useSteadyRows(filtered, scrolled || selectedId !== null);

  const filtering = decision !== "all" || agent !== "all" || query.trim() !== "";
  const selected = filtered.find((r) => r.id === selectedId) ?? null;

  useEffect(() => {
    if (selectedId === null) return;
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && !e.defaultPrevented && setSelectedId(null);
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [selectedId]);

  const docked = wide && selected !== null;

  const clear = () => {
    setQuery("");
    setDecision("all");
    setAgent("all");
  };

  const older = async () => {
    setLoading(true);
    setLoadFailed(false);
    try {
      setAtStart(!(await loadOlder()));
    } catch {
      setLoadFailed(true);
    } finally {
      setLoading(false);
    }
  };

  const detail = (
    <RequestDetail
      req={selected}
      onClose={() => setSelectedId(null)}
      onFilter={(q) => {
        setQuery(q);
        setDecision("all");
        setAgent("all");
        if (!wide) setSelectedId(null);
      }}
    />
  );

  // On a wide screen the log owns the viewport and scrolls inside its own card,
  // so the filters and the detail stay put while you read down it. 57px is the
  // header above. On a phone the page itself scrolls.
  return (
    <div className="flex min-h-0 min-w-0 flex-1 flex-col gap-3.5 p-4 sm:p-6 md:h-[calc(100svh-57px)] md:flex-none">
      <PageHeader title="Requests">Everything your agents asked for, newest first.</PageHeader>

      <div className="flex flex-wrap items-center gap-2">
        <div className="relative min-w-[200px] flex-1 basis-full lg:basis-0">
          <Search className="text-muted-foreground pointer-events-none absolute top-1/2 left-3 size-3.5 -translate-y-1/2" />
          <Input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search the loaded requests"
            aria-label="Search requests"
            className="h-[34px] pl-9 md:text-[13px]"
          />
        </div>

        <Select value={decision} onValueChange={setDecision}>
          <SelectTrigger size="sm" className="flex-1 data-[size=sm]:h-[34px] sm:w-[150px] sm:flex-none" aria-label="Decision">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">All decisions</SelectItem>
            <SelectItem value="allow">Allowed</SelectItem>
            <SelectItem value="deny">Denied</SelectItem>
          </SelectContent>
        </Select>

        <Select value={agent} onValueChange={setAgent}>
          <SelectTrigger size="sm" className="flex-1 data-[size=sm]:h-[34px] sm:w-[150px] sm:flex-none" aria-label="Agent">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">All agents</SelectItem>
            {agents.map((a) => (
              <SelectItem key={a} value={a}>
                {a === "-" ? "Unknown caller" : a}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>

        {filtering && (
          <Button variant="ghost" size="sm" className="h-[34px]" onClick={clear}>
            <X className="size-3.5" />
            Clear
          </Button>
        )}
      </div>

      <div className={cn("grid min-h-0 flex-1 grid-cols-1 gap-4", docked && "xl:grid-cols-[minmax(0,1fr)_380px]")}>
        <Card className="flex min-h-0 min-w-0 flex-col gap-0 overflow-hidden py-0">
          <div
            ref={list}
            className="min-h-0 flex-1 overflow-auto [scrollbar-width:thin]"
            onScroll={(e) => setScrolled(e.currentTarget.scrollTop > 0)}
            {...steady.pointer}
          >
            <RequestsTable
              rows={steady.rows}
              selectedId={selectedId}
              onSelect={(r) => setSelectedId(r.id === selectedId ? null : r.id)}
              showReason={!docked}
              emptyMessage={
                filtering
                  ? "None of the loaded requests match. Older ones are not searched until you load them."
                  : "No requests yet. This fills in as your agents work."
              }
            />
          </div>
          {ready && requests.length > 0 && (
            <div className="text-muted-foreground flex h-11 shrink-0 items-center gap-3 border-t px-[18px] text-[12.5px]">
              <span className="tabular-nums">
                {filtering
                  ? `${formatCount(filtered.length)} of ${formatCount(requests.length)} loaded`
                  : `${formatCount(requests.length)} loaded`}
              </span>
              {steady.waiting > 0 && (
                <button
                  type="button"
                  className="text-primary focus-visible:ring-ring/50 rounded font-medium tabular-nums outline-none hover:underline focus-visible:ring-3"
                  onClick={() => {
                    steady.catchUp();
                    list.current?.scrollTo({ top: 0 });
                  }}
                >
                  Show {steady.waiting} new
                </button>
              )}
              {loadFailed && <span className="text-deny-foreground">Could not load more. Try again.</span>}
              {atStart || requests.length < 100 ? (
                <span className="ml-auto">That is the whole log</span>
              ) : (
                <Button
                  variant="ghost"
                  size="sm"
                  className="-mr-2 ml-auto h-7"
                  disabled={loading}
                  onClick={() => void older()}
                >
                  {loading ? "Loading" : "Load older"}
                </Button>
              )}
            </div>
          )}
        </Card>

        {docked && <Card className="flex min-h-0 flex-col gap-0 overflow-hidden py-0">{detail}</Card>}
      </div>

      {!wide && (
        <Sheet open={selected !== null} onOpenChange={(open) => !open && setSelectedId(null)}>
          <SheetContent showCloseButton={false} className="w-full gap-0 sm:max-w-[420px]">
            <SheetTitle className="sr-only">Request</SheetTitle>
            <SheetDescription className="sr-only">Why this request was decided the way it was</SheetDescription>
            {detail}
          </SheetContent>
        </Sheet>
      )}
    </div>
  );
}
