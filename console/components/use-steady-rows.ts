"use client";

import { useCallback, useMemo, useState, type PointerEvent } from "react";
import type { RequestRow } from "@/lib/types";

const newestId = (rows: readonly RequestRow[]) => rows.reduce((max, r) => Math.max(max, r.id), 0);

/**
 * A live list that stays put while someone is using it.
 *
 * New rows push the others down, so a row can slide out from under the pointer
 * in the moment before a click. While `hold` is true, or the pointer is over the
 * list, new rows are counted instead of shown.
 */
export function useSteadyRows(rows: RequestRow[], hold = false) {
  const [pointerOver, setPointerOver] = useState(false);
  const [heldAt, setHeldAt] = useState<number | null>(null);

  const holding = hold || pointerOver;
  if (holding && heldAt === null && rows.length > 0) setHeldAt(newestId(rows));
  if (!holding && heldAt !== null) setHeldAt(null);

  const shown = useMemo(() => (heldAt === null ? rows : rows.filter((r) => r.id <= heldAt)), [rows, heldAt]);
  const catchUp = useCallback(() => setHeldAt(null), []);

  return {
    rows: shown,
    waiting: rows.length - shown.length,
    catchUp,
    pointer: {
      // A tap also "enters" and never leaves, which would hold the list for good.
      onPointerEnter: (e: PointerEvent) => e.pointerType === "mouse" && setPointerOver(true),
      onPointerLeave: () => setPointerOver(false),
    },
  };
}
