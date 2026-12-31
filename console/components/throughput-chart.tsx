"use client";

import { useMemo } from "react";
import { Bar, BarChart, CartesianGrid, XAxis, YAxis } from "recharts";
import {
  ChartContainer,
  ChartTooltip,
  ChartTooltipContent,
  type ChartConfig,
} from "@/components/ui/chart";
import { Skeleton } from "@/components/ui/skeleton";
import type { Summary } from "@/lib/types";
import { cn } from "@/lib/utils";

const SERIES = [
  { key: "deny", label: "Denied", color: "var(--deny)", dot: "bg-deny" },
  { key: "approved", label: "Approved by you", color: "var(--held)", dot: "bg-held" },
  { key: "allow", label: "Allowed", color: "color-mix(in oklab, var(--allow) 50%, var(--card))", dot: "bg-allow/50" },
] as const;

const CONFIG = Object.fromEntries(
  SERIES.map((s) => [s.key, { label: s.label, color: s.color }]),
) satisfies ChartConfig;

const TICK = { fill: "var(--muted-foreground)" };
const HOUR_MS = 3_600_000;

function hourLabel(t: number): string {
  return new Date(t).toLocaleTimeString([], { hour: "numeric" });
}

/**
 * Requests per hour, stacked by verdict.
 *
 * Bars, because these are counts per hour and a line would draw values between
 * the hours that never happened. Denials sit on the baseline: that is the one
 * place their height can be compared from hour to hour, and a spike of them is
 * what this chart is for. Allowed traffic is most of the ink, so it is muted.
 */
export function ThroughputChart({ hourly }: { hourly: Summary["hourly"] | undefined }) {
  // Identity follows the numbers, so a poll that changed nothing redraws nothing.
  const signature = hourly?.map((h) => `${h.t}.${h.allow}.${h.approved}.${h.deny}`).join() ?? "";
  // eslint-disable-next-line react-hooks/exhaustive-deps
  const data = useMemo(() => hourly ?? [], [signature]);

  if (!hourly) return <Skeleton className="h-[232px] w-full" />;

  if (data.every((h) => h.allow + h.approved + h.deny === 0)) {
    return (
      <div className="text-muted-foreground flex h-[232px] items-center justify-center text-center text-[13px]">
        No requests in the last 24 hours. This fills in as your agents work.
      </div>
    );
  }

  return (
    <div className="flex flex-col gap-3">
      <ChartContainer config={CONFIG} className="aspect-auto h-[204px] w-full">
        <BarChart data={data} margin={{ left: 0, right: 0, top: 6, bottom: 0 }} barCategoryGap="22%">
          <CartesianGrid vertical={false} stroke="var(--border-soft)" />
          <YAxis
            width={34}
            tickLine={false}
            axisLine={false}
            tickMargin={8}
            tick={TICK}
            tickCount={5}
            allowDecimals={false}
            className="tabular-nums"
          />
          <XAxis
            dataKey="t"
            tickLine={false}
            axisLine={false}
            tickMargin={10}
            tick={TICK}
            minTickGap={36}
            tickFormatter={hourLabel}
          />
          <ChartTooltip
            isAnimationActive={false}
            cursor={{ fill: "var(--muted)", opacity: 0.6 }}
            content={
              <ChartTooltipContent
                className="min-w-[190px]"
                labelFormatter={(_, p) => {
                  const t = Number(p?.[0]?.payload?.t);
                  return `${hourLabel(t)} to ${hourLabel(t + HOUR_MS)}`;
                }}
                indicator="dot"
              />
            }
          />
          {SERIES.map((s) => (
            <Bar
              key={s.key}
              dataKey={s.key}
              stackId="verdict"
              fill={`var(--color-${s.key})`}
              isAnimationActive={false}
              maxBarSize={26}
            />
          ))}
        </BarChart>
      </ChartContainer>
      <div className="flex flex-wrap gap-x-4 gap-y-1 pl-[34px]">
        {SERIES.map((s) => (
          <span key={s.key} className="text-muted-foreground flex items-center gap-1.5 text-xs">
            <span className={cn("size-2 rounded-[2px]", s.dot)} />
            {s.label}
          </span>
        ))}
      </div>
    </div>
  );
}
