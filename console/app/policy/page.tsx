"use client";

import { useId, useState } from "react";
import { Lock, Plus, X } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { Page, PageHeader } from "@/components/page-header";
import { Panel } from "@/components/panel";
import { RemotePolicyAlert } from "@/components/policy-alerts";
import { SaveBar } from "@/components/save-bar";
import { useModal } from "@/components/use-modal";
import { usePolicy } from "@/components/use-policy";
import type { EditorGrant, Entry } from "@/lib/capabilities";
import { SUGGESTED_ACTIONS, TOOL_PRESETS, type ToolPreset } from "@/lib/tools";
import { cn } from "@/lib/utils";

type ListKey = "allow" | "require_approval" | "deny";

const LISTS: Array<{
  key: ListKey;
  label: string;
  labelClass: string;
  chipClass: string;
}> = [
  {
    key: "allow",
    label: "Allow",
    labelClass: "text-allow-foreground",
    chipClass: "border-allow/30 bg-allow/10 text-allow-foreground",
  },
  {
    key: "require_approval",
    label: "Ask me",
    labelClass: "text-held-foreground",
    chipClass: "border-held/30 bg-held/10 text-held-foreground",
  },
  {
    key: "deny",
    label: "Deny",
    labelClass: "text-deny-foreground",
    chipClass: "border-deny/30 bg-deny/10 text-deny-foreground",
  },
];

function isScoped(e: Entry): e is Record<string, unknown> {
  return typeof e === "object" && e !== null;
}
function scoped(e: Record<string, unknown>): { action: string; targets: string } {
  return {
    action: typeof e.action === "string" ? e.action : "?",
    targets: Array.isArray(e.targets) ? e.targets.join(", ") : "",
  };
}

export default function RulesPage() {
  const { doc, grants, dirty, busy, msg, setMsg, edit, undo, save } = usePolicy();
  const [newTool, setNewTool] = useState("");
  const { confirm, node: modalNode } = useModal();

  /** An action is in one list: with two, the stricter wins and the other is dead
   *  text that reads like permission. So adding it here takes it from there. */
  const addPattern = (tool: string, key: ListKey, value: string) => {
    const grant = grants.find((g) => g.tool === tool);
    if (!grant || grant[key].includes(value)) return;
    const from = LISTS.find((l) => l.key !== key && grant[l.key].includes(value));
    const scoped = LISTS.find((l) => l.key !== key && grant[l.key].some((e) => isScoped(e) && e.action === value));
    edit((held) =>
      held.map((g) =>
        g.tool !== tool
          ? g
          : {
              ...g,
              allow: g.allow.filter((e) => e !== value),
              require_approval: g.require_approval.filter((e) => e !== value),
              deny: g.deny.filter((e) => e !== value),
              [key]: [...g[key], value],
            },
      ),
    );
    const to = LISTS.find((l) => l.key === key)?.label;
    if (from) setMsg({ kind: "info", text: `Moved ${value} from ${from.label} to ${to}.` });
    else if (scoped) setMsg({ kind: "warn", text: `${value} is also under ${scoped.label} in policy.yaml. The stricter one wins.` });
  };
  const removeEntry = (tool: string, key: ListKey, idx: number) =>
    edit((g) => {
      const t = g.find((x) => x.tool === tool);
      if (t) t[key].splice(idx, 1);
      return g;
    });
  const removeTool = async (tool: string) => {
    const t = grants.find((x) => x.tool === tool);
    const hasScoped = t && [...t.allow, ...t.require_approval, ...t.deny].some(isScoped);
    if (hasScoped) {
      const ok = await confirm({
        title: `Remove ${tool}?`,
        body: (
          <>
            It has rules limited to specific targets, which can only be written again in policy.yaml. Nothing is
            removed until you save.
          </>
        ),
        confirmLabel: "Remove",
        tone: "danger",
      });
      if (!ok) return;
    }
    edit((g) => g.filter((x) => x.tool !== tool));
  };
  const addTool = () => {
    const name = newTool.trim();
    if (!name) return;
    if (grants.some((g) => g.tool === name)) {
      setMsg({ kind: "err", text: `${name} already has rules below.` });
      return;
    }
    edit((g) => [...g, { tool: name, allow: [], require_approval: [], deny: [] }]);
    setNewTool("");
  };
  const addPreset = (p: ToolPreset) => {
    edit((g) => [
      ...g,
      {
        tool: p.tool,
        allow: [...p.seed.allow],
        require_approval: [...p.seed.require_approval],
        deny: [...p.seed.deny],
      },
    ]);
    setMsg({ kind: "info", text: `Added ${p.label}: reading is allowed and changes ask you first. Look it over, then save.` });
  };

  return (
    <Page>
      <PageHeader title="Rules">
        What agents may do with each tool. When rules overlap, deny wins, then ask, then allow. Anything with no rule
        is refused.
      </PageHeader>

      {doc && !doc.editable && <RemotePolicyAlert />}

      {!doc ? (
        <Skeleton className="h-[420px] w-full rounded-xl" />
      ) : (
        <>
          <div className="grid grid-cols-1 items-start gap-4 lg:grid-cols-2 2xl:grid-cols-3">
            {grants.map((g) => (
              <ToolRules
                key={g.tool}
                grant={g}
                editable={doc.editable}
                onAdd={(key, value) => addPattern(g.tool, key, value)}
                onRemove={(key, i) => removeEntry(g.tool, key, i)}
                onRemoveTool={() => void removeTool(g.tool)}
              />
            ))}

            {doc.editable && (
              <Panel title="Add a tool" className="border-dashed">
                <div className="flex flex-col gap-3 px-[18px] py-4">
                  <p className="text-muted-foreground text-[12.5px]">
                    These start with reading allowed and changes asking you first. The name has to match an upstream
                    in grenz.yaml.
                  </p>
                  <div className="flex flex-wrap gap-2">
                    {TOOL_PRESETS.filter((p) => !grants.some((g) => g.tool === p.tool)).map((p) => (
                      <Button key={p.tool} type="button" variant="outline" size="sm" onClick={() => addPreset(p)}>
                        <Plus /> {p.label}
                      </Button>
                    ))}
                  </div>
                  <form
                    className="flex gap-2"
                    onSubmit={(e) => {
                      e.preventDefault();
                      addTool();
                    }}
                  >
                    <Input
                      value={newTool}
                      onChange={(e) => setNewTool(e.target.value)}
                      placeholder="Another tool"
                      aria-label="Tool name"
                      className="h-8 text-[13px]"
                    />
                    <Button type="submit" variant="outline" className="h-8" disabled={!newTool.trim()}>
                      Add
                    </Button>
                  </form>
                </div>
              </Panel>
            )}
          </div>

          {doc.advancedSections.length > 0 && (
            <p className="text-muted-foreground text-[12.5px]">
              Your policy.yaml also sets {doc.advancedSections.join(", ")}. Those are edited in the file, and saving
              here leaves them and your comments alone.
            </p>
          )}
        </>
      )}
      <SaveBar dirty={dirty} busy={busy} msg={msg} onSave={() => void save()} onDiscard={undo} />
      {modalNode}
    </Page>
  );
}

function ToolRules({
  grant: g,
  editable,
  onAdd,
  onRemove,
  onRemoveTool,
}: {
  grant: EditorGrant;
  editable: boolean;
  onAdd: (key: ListKey, value: string) => void;
  onRemove: (key: ListKey, index: number) => void;
  onRemoveTool: () => void;
}) {
  const used = new Set([...g.allow, ...g.require_approval, ...g.deny].filter((e) => typeof e === "string"));
  const unused = (SUGGESTED_ACTIONS[g.tool] ?? []).filter((s) => !used.has(s));

  return (
    <Panel
      title={<span className="font-mono text-[13.5px]">{g.tool}</span>}
      action={
        editable && (
          <Button variant="ghost" size="sm" className="text-muted-foreground -my-1 -mr-2" onClick={onRemoveTool}>
            Remove<span className="sr-only"> {g.tool}</span>
          </Button>
        )
      }
    >
      {LISTS.map(({ key, label, labelClass, chipClass }) => (
        <section key={key} aria-label={label} className="border-border-soft border-b px-[18px] py-3.5 last:border-b-0">
          <h3 className={cn("text-[12.5px] font-medium", labelClass)}>{label}</h3>
          <div className="mt-2 flex flex-wrap gap-1.5">
            {g[key].length === 0 && <span className="text-muted-foreground text-[12.5px]">Nothing</span>}
            {g[key].map((e, i) => (
              <span
                key={isScoped(e) ? `s${i}` : e}
                title={isScoped(e) ? "Carries a target, message or schedule. Edit it in policy.yaml." : undefined}
                className={cn(
                  "inline-flex max-w-full items-center gap-1 rounded-md border px-2 py-0.5 font-mono text-[12px]",
                  editable && !isScoped(e) && "py-0 pr-0",
                  chipClass,
                )}
              >
                {isScoped(e) ? (
                  <span className="min-w-0 break-words">
                    <Lock aria-label="Edited in policy.yaml" className="mr-1 inline size-3 -translate-y-px opacity-60" />
                    {scoped(e).action}
                    {scoped(e).targets && (
                      <span className="text-muted-foreground"> on {scoped(e).targets}</span>
                    )}
                  </span>
                ) : (
                  <>
                    {e}
                    {editable && (
                      <button
                        type="button"
                        onClick={() => onRemove(key, i)}
                        aria-label={`Remove ${e} from ${label}`}
                        className="hover:bg-foreground/10 focus-visible:ring-ring/50 flex size-6 items-center justify-center rounded-md outline-none focus-visible:ring-2"
                      >
                        <X className="size-3" />
                      </button>
                    )}
                  </>
                )}
              </span>
            ))}
          </div>
          {editable && <AddRule tool={g.tool} list={label} options={unused} onAdd={(v) => onAdd(key, v)} />}
        </section>
      ))}
    </Panel>
  );
}

const ACTION = /^(\*|[^\s:]+:\S+)$/;

/** Type an action, or pick one the tool really has. */
function AddRule({
  tool,
  list,
  options,
  onAdd,
}: {
  tool: string;
  list: string;
  options: readonly string[];
  onAdd: (value: string) => void;
}) {
  const [value, setValue] = useState("");
  const [invalid, setInvalid] = useState(false);
  const id = useId();
  return (
    <form
      className="mt-2.5 flex flex-wrap gap-2"
      onSubmit={(e) => {
        e.preventDefault();
        const action = value.trim();
        if (!ACTION.test(action)) {
          setInvalid(true);
          return;
        }
        onAdd(action);
        setValue("");
      }}
    >
      <Input
        value={value}
        onChange={(e) => {
          setValue(e.target.value);
          setInvalid(false);
        }}
        aria-invalid={invalid}
        list={options.length > 0 ? id : undefined}
        placeholder="Add an action"
        aria-label={`Add an action to ${list} for ${tool}`}
        className="h-[30px] flex-1 font-mono text-[12px] placeholder:font-sans"
      />
      {options.length > 0 && (
        <datalist id={id}>
          {options.map((o) => (
            <option key={o} value={o} />
          ))}
        </datalist>
      )}
      <Button type="submit" size="sm" variant="outline" className="h-[30px]" disabled={!value.trim()}>
        Add
      </Button>
      {invalid && (
        <p role="alert" className="text-deny-foreground basis-full text-[12.5px]">
          An action looks like pr:merge, pr:* or *, with no spaces.
        </p>
      )}
    </form>
  );
}
