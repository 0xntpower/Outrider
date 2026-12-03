import type { FetchStatus } from "@tanstack/solid-query"
import { Alert, AlertDescription, AlertTitle } from "~/components/primitives/alert"
import { Button } from "~/components/ui/button"

type LoadErrorProps = {
  /** What failed, as the alert's title, such as "Sites could not be loaded". */
  title: string
  /** The query that failed. */
  query: { error: Error | null; fetchStatus: FetchStatus; refetch: () => unknown }
  /** bad, the default, when the view has nothing to show. warn when a
   *  refetch failed and the view still shows what it loaded before, which
   *  may be out of date. */
  variant?: "bad" | "warn"
}

/** A query that failed: what failed, the reason, and a retry (HRW 7.2). The
 *  reason is the error's message, which names the next step for every error
 *  apiFetch throws but a missing record's 404. That one names what was not
 *  found, and a page that can show it renders its own way back beside it. */
export function LoadError(props: LoadErrorProps) {
  return (
    <div class="flex flex-col items-start gap-3">
      <Alert variant={props.variant ?? "bad"} class="w-full">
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
