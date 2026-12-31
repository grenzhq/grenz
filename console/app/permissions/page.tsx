"use client";

import { useMemo, useState } from "react";
import Link from "next/link";
import { ChevronRight } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { Page, PageHeader } from "@/components/page-header";
import { Panel } from "@/components/panel";
import { ExecGuardOffAlert, RemotePolicyAlert } from "@/components/policy-alerts";
import { StateToggle, STATE_TONE, STATE_WORD } from "@/components/state-toggle";
import { SaveBar } from "@/components/save-bar";
import { useModal } from "@/components/use-modal";
import { usePolicy } from "@/components/use-policy";
import {
  GROUPS,
  applyCapability,
  losesScope,
  readCapabilities,
  type CapState,
  type CapabilityRow,
} from "@/lib/capabilities";
import { cn } from "@/lib/utils";

const BASH = "bash";

export default function PermissionsPage() {
  const { doc, grants, dirty, busy, msg, edit, undo, save } = usePolicy();
  const [open, setOpen] = useState<string | null>(null);
  const { confirm, node: modalNode } = useModal();

  const bash = grants.find((g) => g.tool === BASH);
  const view = useMemo(() => readCapabilities(bash), [bash]);

  const change = async (row: CapabilityRow, next: CapState) => {
    if (losesScope(row, next)) {
      const ok = await confirm({
        title: `Block ${row.cap.name.toLowerCase()}?`,
        body: (
          <>
            Today this is limited to {row.narrowedTo} specific {row.narrowedTo === 1 ? "target" : "targets"}. Blocking
            replaces that with a flat refusal, so you would have to write the limits again to get them back.
          </>
        ),
        confirmLabel: "Block it",
        tone: "danger",
      });
      if (!ok) return;
    }
    edit((held) => {
      const current = held.find((g) => g.tool === BASH) ?? { tool: BASH, allow: [], require_approval: [], deny: [] };
      const updated = applyCapability(current, row.cap.id, next);
      return held.some((g) => g.tool === BASH)
        ? held.map((g) => (g.tool === BASH ? updated : g))
        : [...held, updated];
    });
  };

  return (
    <Page>
      <PageHeader title="Permissions">
        What your agents may run in a shell on this machine. Anything not covered here is refused. You can also{" "}
        <Link href="/setup" className="text-primary font-medium hover:underline">
          start from what your agent already did
        </Link>
        .
      </PageHeader>

      {doc && !doc.execGuard && <ExecGuardOffAlert />}
      {doc && !doc.editable && <RemotePolicyAlert />}

      {!doc ? (
        <Skeleton className="h-[420px] w-full rounded-xl" />
      ) : (
        <>
          {GROUPS.map((group) => (
            <Panel key={group.id} title={group.title} description={group.note}>
              {view.rows
                .filter((r) => r.cap.group === group.id)
                .map((r) => (
                  <Row
                    key={r.cap.id}
                    row={r}
                    open={open === r.cap.id}
                    onOpen={() => setOpen(open === r.cap.id ? null : r.cap.id)}
                    disabled={!doc.editable}
                    onChange={(next) => void change(r, next)}
                  />
                ))}
            </Panel>
          ))}

          {view.leftovers.length > 0 && (
            <Panel
              title="Your own rules"
              description="Rules in your policy that fit none of the names above. They apply as written, and nothing here changes them."
            >
              {view.leftovers.map((l, i) => (
                <div
                  key={`${l.clause}-${l.action}-${i}`}
                  className="border-border-soft flex flex-wrap items-start gap-x-3.5 gap-y-2 border-b px-[18px] py-3 last:border-b-0"
                >
                  <span className="w-28 shrink-0 pt-0.5 font-mono text-[12px]">{l.action}</span>
                  <div className="flex min-w-0 flex-1 flex-wrap gap-1.5">
                    {l.targets.length === 0 ? (
                      <span className="text-muted-foreground text-[12.5px]">any command</span>
                    ) : (
                      l.targets.map((t) => <CommandChip key={t}>{t}</CommandChip>)
                    )}
                  </div>
                  <span className={cn("shrink-0 pt-0.5 text-[12.5px] font-medium", STATE_TONE[l.state])}>
                    {STATE_WORD[l.state]}
                  </span>
                </div>
              ))}
            </Panel>
          )}

          <Card className="gap-2 px-[18px] py-3.5 text-[12.5px]">
            <Legend state="allow" text="It runs without interrupting you." />
            <Legend state="ask" text="The agent waits for your answer. After 5 minutes with none, it is refused." />
            <Legend state="block" text="It is refused, and a temporary grant cannot reopen it." />
          </Card>
        </>
      )}

      <SaveBar dirty={dirty} busy={busy} msg={msg} onSave={() => void save()} onDiscard={undo} />
      {modalNode}
    </Page>
  );
}

function Row({
  row: r,
  open,
  onOpen,
  disabled,
  onChange,
}: {
  row: CapabilityRow;
  open: boolean;
  onOpen: () => void;
  disabled: boolean;
  onChange: (next: CapState) => void;
}) {
  return (
    <div className="border-border-soft border-b last:border-b-0">
      <div className="flex flex-wrap items-center gap-x-4 gap-y-2.5 px-[18px] py-3.5">
        <div className="min-w-[220px] flex-1">
          <div className="text-[13.5px] font-medium">{r.cap.name}</div>
          <p className="text-muted-foreground mt-0.5 text-[12.5px]">
            {r.cap.description.split("`").map((part, i) =>
              i % 2 ? (
                <code key={i} className="font-mono text-[12px]">
                  {part}
                </code>
              ) : (
                part
              ),
            )}
          </p>
          {r.present ? (
            <button
              type="button"
              aria-expanded={open}
              onClick={onOpen}
              className="text-muted-foreground hover:text-foreground focus-visible:ring-ring/50 -ml-0.5 mt-1 inline-flex items-center gap-0.5 rounded text-[12px] outline-none focus-visible:ring-3"
            >
              <ChevronRight className={cn("size-3 transition-transform", open && "rotate-90")} />
              {r.commands.length} {r.commands.length === 1 ? "command" : "commands"}
              {r.narrowedTo > 0 && `, limited to ${r.narrowedTo} ${r.narrowedTo === 1 ? "target" : "targets"}`}
            </button>
          ) : (
            <p className="text-muted-foreground mt-1 text-[12px]">Not set, so it is refused.</p>
          )}
        </div>

        {r.mixed && (
          <Link href="/policy" className="text-held-foreground text-[12.5px] hover:underline">
            Its rules disagree. Change them under Rules.
          </Link>
        )}
        <StateToggle label={r.cap.name} value={r.present ? r.state : null} disabled={disabled || r.mixed} onChange={onChange} />
      </div>

      {open && r.present && (
        <div className="flex flex-wrap gap-1.5 px-[18px] pb-4">
          {r.commands.map((c) => (
            <CommandChip key={c}>{c}</CommandChip>
          ))}
        </div>
      )}
    </div>
  );
}

function CommandChip({ children }: { children: React.ReactNode }) {
  return (
    <span className="bg-card-inset rounded-md border px-2 py-0.5 font-mono text-[11.5px] break-all">{children}</span>
  );
}

function Legend({ state, text }: { state: CapState; text: string }) {
  return (
    <div className="flex gap-3">
      <span className={cn("w-14 shrink-0 font-medium", STATE_TONE[state])}>{STATE_WORD[state]}</span>
      <span className="text-muted-foreground">{text}</span>
    </div>
  );
}
