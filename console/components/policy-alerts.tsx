import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";

export function RemotePolicyAlert() {
  return (
    <Alert>
      <AlertTitle>This policy is managed somewhere else.</AlertTitle>
      <AlertDescription>
        <p>
          It arrives signed from the address in <code className="font-mono">policy_source</code>, so it is read-only
          here. Change it there.
        </p>
      </AlertDescription>
    </Alert>
  );
}

export function ExecGuardOffAlert() {
  return (
    <Alert className="border-held/40">
      <AlertTitle>Shell commands are not being checked.</AlertTitle>
      <AlertDescription>
        <p>
          These permissions do nothing yet. Add <code className="font-mono">exec_guard: true</code> to grenz.yaml and
          restart the proxy, then register <code className="font-mono">grenz hook</code> in your agent&rsquo;s settings.
          The steps are in docs/bash-guard.md.
        </p>
      </AlertDescription>
    </Alert>
  );
}
