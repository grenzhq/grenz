"use client";

import { useCallback, useEffect, useState } from "react";
import { useConsole } from "@/components/console-data";
import type { Msg } from "@/components/notice";
import type { EditorGrant } from "@/lib/capabilities";

export interface PolicyDoc {
  editable: boolean;
  grants: EditorGrant[];
  advancedSections: string[];
  digest: string;
  /** Off means agents' shell commands are not checked, whatever the rules say. */
  execGuard: boolean;
}

/**
 * A working copy of the policy, shared by every screen that edits it.
 *
 * Loading waits for the proxy rather than failing once: a console opened before
 * `grenz run` fills in when it starts. Edits stay here until `save`, and a
 * policy changed on disk in the meantime is never overwritten.
 */
export function usePolicy() {
  const { problem } = useConsole();
  const [doc, setDoc] = useState<PolicyDoc | null>(null);
  const [grants, setGrants] = useState<EditorGrant[]>([]);
  const [dirty, setDirty] = useState(false);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<Msg | null>(null);

  const load = useCallback(async () => {
    try {
      const res = await fetch("/api/policy", { cache: "no-store" });
      if (!res.ok) return;
      const d = (await res.json()) as PolicyDoc;
      setDoc(d);
      setGrants(structuredClone(d.grants));
      setDirty(false);
    } catch {
      // The banner above every screen already says the proxy is not answering.
    }
  }, []);

  const loaded = doc !== null;
  useEffect(() => {
    if (!loaded && problem === null) void load();
  }, [loaded, problem, load]);

  useEffect(() => {
    if (!dirty) return;
    const warn = (e: BeforeUnloadEvent) => e.preventDefault();
    window.addEventListener("beforeunload", warn);
    return () => window.removeEventListener("beforeunload", warn);
  }, [dirty]);

  const edit = useCallback((change: (g: EditorGrant[]) => EditorGrant[]) => {
    setGrants((held) => change(structuredClone(held)));
    setDirty(true);
    setMsg(null);
  }, []);

  const undo = useCallback(() => {
    if (doc) setGrants(structuredClone(doc.grants));
    setDirty(false);
    setMsg(null);
  }, [doc]);

  /** Resolves true when the policy was written. */
  const save = useCallback(
    async (next: EditorGrant[] = grants): Promise<boolean> => {
      if (!doc) return false;
      setBusy(true);
      setMsg(null);
      try {
        const res = await fetch("/api/policy", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ grants: next, dryRun: false, baseDigest: doc.digest }),
        });
        const body = (await res.json().catch(() => ({}))) as { error?: string; detail?: string; digest?: string };
        if (res.ok) {
          setDoc({ ...doc, grants: next, digest: body.digest ?? doc.digest });
          setGrants(structuredClone(next));
          setDirty(false);
          setMsg({ kind: "ok", text: "Saved. It applies from the next request." });
          return true;
        }
        if (res.status === 409 && body.error === "stale_edit") {
          await load();
          setMsg({
            kind: "err",
            text: "The policy file changed while you were editing, so nothing was written. This is the new version. Make your change again.",
          });
        } else {
          setMsg({ kind: "err", text: `Not saved: ${body.detail ?? body.error ?? `error ${res.status}`}.` });
        }
      } catch {
        setMsg({ kind: "err", text: "Not saved: the proxy did not answer." });
      } finally {
        setBusy(false);
      }
      return false;
    },
    [doc, grants, load],
  );

  return { doc, grants, dirty, busy, msg, setMsg, edit, undo, save };
}
