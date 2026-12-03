import type { FetchStatus } from "@tanstack/solid-query"
import { Alert, AlertDescription, AlertTitle } from "~/components/primitives/alert"
import { Button } from "~/components/ui/button"

type LoadErrorProps = {
  /** What failed, as the alert's title, such as "Sites could not be loaded". */
  title: string
  /** The query that failed. */
  query: { error: Error | null; fetchStatus: FetchStatus; refetch: () => unknown }
}

/** A query that failed: what failed, the reason, and a retry (HRW 7.2). The
 *  reason is the error's message. Every error apiFetch throws has a message
 *  that names the next step, so a query fetched through it needs no more. */
export function LoadError(props: LoadErrorProps) {
  return (
    <div class="flex flex-col items-start gap-3">
      <Alert variant="bad" class="w-full">
        <AlertTitle>{props.title}</AlertTitle>
        <AlertDescription class="first-letter:uppercase">
          {props.query.error?.message}
        </AlertDescription>
      </Alert>
      <Button
        variant="outline"
        busy={props.query.fetchStatus === "fetching"}
        onClick={() => props.query.refetch()}
      >
        Retry
      </Button>
    </div>
  )
}
