"use client";

import { useEffect, useMemo, useState } from "react";
import { useRouter } from "next/navigation";
import Link from "next/link";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { useConsole, useNow } from "@/components/console-data";
import { Notice } from "@/components/notice";
import { EmptyNote, Page, PageHeader } from "@/components/page-header";
import { Panel } from "@/components/panel";
import { ExecGuardOffAlert, RemotePolicyAlert } from "@/components/policy-alerts";
import { StateToggle, STATE_WORD } from "@/components/state-toggle";
import { usePolicy } from "@/components/use-policy";
import { applyCapability, type CapState, type EditorGrant } from "@/lib/capabilities";
import { agoPhrase, formatCount } from "@/lib/format";
import { buildReview, type ReviewItem } from "@/lib/review";
import type { RequestRow } from "@/lib/types";

const BASH = "bash";
/** The most the proxy returns at once. */
const HISTORY = 500;

export default function SetupPage() {
  const router = useRouter();
  const { problem } = useConsole();
  const { doc, grants, msg, busy, save } = usePolicy();
  const [log, setLog] = useState<RequestRow[] | null>(null);
  const [choices, setChoices] = useState<Record<string, CapState>>({});

  // Read once. Suggestions that moved while you were answering them would be
  // worse than ones a minute old.
  useEffect(() => {
    if (log !== null || problem !== null) return;
    void (async () => {
      const res = await fetch(`/api/requests?limit=${HISTORY}`, { cache: "no-store" }).catch(() => null);
      if (res?.ok) setLog(((await res.json()) as { requests: RequestRow[] }).requests);
    })();
  }, [log, problem]);

  const review = useMemo(() => buildReview(log ?? []), [log]);

  // The suggestions are the starting position; a click replaces one of them.
  const stateOf = (item: ReviewItem): CapState => choices[item.cap.id] ?? item.suggested;
  const set = (id: string, next: CapState) => setChoices((c) => ({ ...c, [id]: next }));

  const all = [...review.flagged, ...review.routine];
  const tally = all.reduce(
    (acc, i) => {
      acc[stateOf(i)] += 1;
      return acc;
    },
    { allow: 0, ask: 0, block: 0 } as Record<CapState, number>,
  );

  const apply = async () => {
    if (!doc) return;
    const existing = grants.find((g) => g.tool === BASH);
    let grant: EditorGrant = existing
      ? structuredClone(existing)
      : { tool: BASH, allow: [], require_approval: [], deny: [] };
    for (const item of all) grant = applyCapability(grant, item.cap.id, stateOf(item));
    const next = existing ? grants.map((g) => (g.tool === BASH ? grant : g)) : [...grants, grant];
    if (await save(next)) router.push("/permissions");
  };

  return (
    <Page>
      <PageHeader title="Set up permissions">
        {review.total > 0
          ? `From the last ${formatCount(review.total)} shell commands your agent tried. Answer each once. You can change any of it later under Permissions.`
          : "Decide what your agent may run from what it already tried."}
      </PageHeader>

      {doc && !doc.execGuard && <ExecGuardOffAlert />}
      {doc && !doc.editable && <RemotePolicyAlert />}
      <Notice msg={msg?.kind === "err" ? msg : null} />

      {log === null ? (
        <Skeleton className="h-[360px] w-full rounded-xl" />
      ) : all.length === 0 ? (
        <Panel title="Commands">
          <EmptyNote>
            <span className="text-foreground block font-medium">No shell commands recorded yet.</span>
            <span className="mx-auto mt-1.5 block max-w-[60ch]">
              Run <code className="font-mono text-[12px]">grenz run --shadow</code> and use your agent for a while.
              Grenz records every command and lets it through, so nothing breaks while you gather a picture.
            </span>
            <Link href="/permissions" className="text-primary mt-3 inline-block font-medium hover:underline">
              Set permissions by hand instead
            </Link>
          </EmptyNote>
        </Panel>
      ) : (
        <>
          {review.flagged.length > 0 && (
            <Panel title="Look at these first" description="Each can reach past your project, or cannot be undone." className="border-held/40">
              {review.flagged.map((item) => (
                <Item key={item.cap.id} item={item} value={stateOf(item)} onChange={(v) => set(item.cap.id, v)} />
              ))}
            </Panel>
          )}
          {review.routine.length > 0 && (
            <Panel title="Routine" description="Filled in with a cautious starting point.">
              {review.routine.map((item) => (
                <Item key={item.cap.id} item={item} value={stateOf(item)} onChange={(v) => set(item.cap.id, v)} />
              ))}
            </Panel>
          )}

          <Card className="bg-card sticky bottom-4 flex-row flex-wrap items-center gap-x-4 gap-y-3 px-[18px] py-3.5 shadow-lg">
            <div className="basis-full sm:flex-1 sm:basis-0">
              <div className="text-[13px] font-medium">
                {tally.allow} allowed, {tally.ask} ask you, {tally.block} blocked
              </div>
              <div className="text-muted-foreground mt-0.5 text-[12.5px]">
                Anything else is refused
                {review.unrecognized > 0 &&
                  `, including ${review.unrecognized} ${review.unrecognized === 1 ? "command" : "commands"} seen here that no permission covers`}
                .
              </div>
            </div>
            <Button variant="ghost" className="flex-1 sm:flex-none" asChild>
              <Link href="/permissions">Not now</Link>
            </Button>
            <Button className="flex-1 sm:flex-none" disabled={busy || !doc?.editable} onClick={() => void apply()}>
              {busy ? "Saving" : "Save these permissions"}
            </Button>
          </Card>
        </>
      )}
    </Page>
  );
}

function Item({ item, value, onChange }: { item: ReviewItem; value: CapState; onChange: (v: CapState) => void }) {
  const now = useNow();
  return (
    <div className="border-border-soft flex flex-wrap items-start gap-x-4 gap-y-3 border-b px-[18px] py-4 last:border-b-0">
      <div className="min-w-[240px] flex-1">
        <h3 className="text-[13.5px] font-medium">{item.cap.name}</h3>
        {item.flag && <p className="text-muted-foreground mt-1 max-w-[70ch] text-[12.5px]">{item.why}</p>}
        <ul className="mt-2 flex flex-col gap-0.5">
          {item.examples.slice(0, item.flag ? 3 : 1).map((e) => (
            <li key={e} className="font-mono text-[12px] break-all">
              {e}
            </li>
          ))}
        </ul>
        <p className="text-muted-foreground mt-1.5 text-[12px]">
          {item.count === 1 ? "Once" : `${formatCount(item.count)} times`}, last seen {agoPhrase(item.lastSeen, now)}
        </p>
      </div>
      <div className="flex flex-col items-end gap-1">
        <StateToggle label={item.cap.name} value={value} onChange={onChange} />
        {value !== item.suggested && (
          <span className="text-muted-foreground text-[12px]">Suggested: {STATE_WORD[item.suggested]}</span>
        )}
      </div>
    </div>
  );
}
