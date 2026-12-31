"use client";

import { AlertTriangle } from "lucide-react";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { useConsole, type Problem } from "@/components/console-data";

const TEXT: Record<Problem, { title: string; body: React.ReactNode }> = {
  unreachable: {
    title: "Grenz is not running.",
    body: (
      <>
        Start it with <code className="font-mono">grenz run</code>. If it runs on another port, start this console
        with <code className="font-mono">GRENZ_PROXY_URL</code> set to its address.
      </>
    ),
  },
  not_grenz: {
    title: "Something else is using Grenz's port.",
    body: "It accepts connections but never answers. A leftover container or a stuck process is the usual cause.",
  },
  unauthorized: {
    title: "Grenz refused this console's token.",
    body: (
      <>
        Point <code className="font-mono">GRENZ_HOME</code> at the home the proxy is using, then restart the console.
      </>
    ),
  },
  failed: {
    title: "Grenz answered with an error.",
    body: (
      <>
        Look at the output of <code className="font-mono">grenz run</code> for the reason. This page keeps trying.
      </>
    ),
  },
};

/** Shown above every screen, because every screen is stale while it is up. */
export function ProblemBanner() {
  const { problem, ready } = useConsole();
  if (!problem) return null;
  return (
    <div className="px-4 pt-4 sm:px-6 sm:pt-6">
      <Alert variant="destructive">
        <AlertTriangle />
        <AlertTitle>{TEXT[problem].title}</AlertTitle>
        <AlertDescription>
          <p>
            {TEXT[problem].body}
            {ready && " What you see below is from before it stopped answering."}
          </p>
        </AlertDescription>
      </Alert>
    </div>
  );
}
