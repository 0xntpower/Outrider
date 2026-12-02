import { useQuery } from "@tanstack/solid-query"
import { Match, type ParentProps, Switch } from "solid-js"
import { fetchHealth } from "~/api/health"
import { Alert, AlertDescription, AlertTitle } from "~/components/primitives/alert"
import { Card, CardContent, CardHeader, CardTitle } from "~/components/primitives/card"
import { Skeleton } from "~/components/primitives/skeleton"
import { Button } from "~/components/ui/button"

/** The placeholder start page: the running server's version, read from
 *  /healthz, until scans arrive. */
export function Overview() {
  const health = useQuery(() => ({ queryKey: ["health"], queryFn: fetchHealth }))
  return (
    <>
      <div class="flex flex-col gap-1">
        <h1 class="text-display font-semibold">Overview</h1>
        <p class="max-w-prose text-muted-foreground">Scans arrive in a later version.</p>
      </div>
      <Card>
        <CardHeader>
          <CardTitle role="heading" aria-level="2">
            Server
          </CardTitle>
        </CardHeader>
        <CardContent>
          <Switch>
            <Match when={health.isPending}>
              <VersionRow>
                <Skeleton class="h-5 w-16" />
              </VersionRow>
            </Match>
            <Match when={health.isError}>
              <div class="flex flex-col items-start gap-3">
                <Alert variant="bad">
                  <AlertTitle>Health check failed</AlertTitle>
                  <AlertDescription>
                    {health.error?.message}. Check that the Outrider server is running, then retry.
                  </AlertDescription>
                </Alert>
                <Button
                  variant="outline"
                  busy={health.fetchStatus === "fetching"}
                  onClick={() => health.refetch()}
                >
                  Retry
                </Button>
              </div>
            </Match>
            <Match when={health.isSuccess}>
              <VersionRow>{health.data?.version}</VersionRow>
            </Match>
          </Switch>
        </CardContent>
      </Card>
    </>
  )
}

function VersionRow(props: ParentProps) {
  return (
    <dl class="flex flex-col gap-1">
      <dt class="text-mini text-muted-foreground">Version</dt>
      <dd class="font-mono text-data">{props.children}</dd>
    </dl>
  )
}
