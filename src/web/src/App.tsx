import { createRouter } from "@solidjs/router"
import { QueryClient, QueryClientProvider, useQuery } from "@tanstack/solid-query"
import { Match, type ParentProps, Switch } from "solid-js"
import { ApiError, ApiTimeoutError, apiFetch } from "~/api/client"
import { isHealth } from "~/api/types"
import { Skeleton } from "~/components/primitives/skeleton"
import { Button } from "~/components/ui/button"
import { ThemeControl } from "~/components/ui/theme-control"
import { NotFound } from "~/pages/not-found"
import { ScanPage } from "~/pages/scan"
import { NewScanPage } from "~/pages/scan-new"
import { SitePage } from "~/pages/site"
import { EditSitePage, NewSitePage } from "~/pages/site-form"
import { SitesList } from "~/pages/sites"
import markUrl from "../../../assets/outrider.svg"

const Router = createRouter({
  routes: [
    { path: "/", component: SitesList },
    { path: "/sites/new", component: NewSitePage },
    { path: "/sites/:id", component: SitePage },
    { path: "/sites/:id/edit", component: EditSitePage },
    { path: "/sites/:id/scans/new", component: NewScanPage },
    { path: "/scans/:id", component: ScanPage },
    { path: "*404", component: NotFound },
  ],
})

/** Retries a failed query up to three times, unless Outrider refused the
 *  request (a 4xx), which it would refuse again, or did not answer within
 *  the timeout, which each retry would wait out again. */
function retryUnlessRefused(failureCount: number, error: Error): boolean {
  if (error instanceof ApiTimeoutError) return false
  return failureCount < 3 && !(error instanceof ApiError && error.status < 500)
}

/** The application: server state, routing, and the chrome around every page. */
export function App() {
  // One client per mounted app, so nothing cached outlives it.
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: retryUnlessRefused } },
  })
  return (
    <QueryClientProvider client={queryClient}>
      <Router>{(route) => <Shell>{route.children}</Shell>}</Router>
    </QueryClientProvider>
  )
}

function Shell(props: ParentProps) {
  return (
    <div class="min-h-dvh">
      <header class="flex flex-wrap items-center justify-between gap-x-4 gap-y-2 border-b px-4 py-3 md:px-6">
        <div class="flex items-center gap-3">
          <a href="/" class="flex items-center gap-2 text-title font-semibold">
            <img src={markUrl} alt="" class="size-6" />
            Outrider
          </a>
          <Version />
        </div>
        <ThemeControl />
      </header>
      <main class="mx-auto flex max-w-5xl flex-col gap-6 px-4 py-8 md:px-6">{props.children}</main>
    </div>
  )
}

/** The running server's version, read from /healthz. */
function Version() {
  const health = useQuery(() => ({
    queryKey: ["health"],
    queryFn: () => apiFetch("/healthz", isHealth),
  }))
  return (
    <Switch>
      <Match when={health.isPending}>
        <Skeleton class="h-4 w-10" />
      </Match>
      <Match when={health.isError}>
        <span class="flex items-center gap-1 text-mini text-muted-foreground">
          Health check failed
          <Button
            variant="ghost"
            size="sm"
            aria-label="Retry the health check"
            busy={health.fetchStatus === "fetching"}
            onClick={() => health.refetch()}
          >
            Retry
          </Button>
        </span>
      </Match>
      <Match when={health.isSuccess}>
        <span class="font-mono text-mini text-muted-foreground">
          <span class="sr-only">Version </span>
          {health.data.version}
        </span>
      </Match>
    </Switch>
  )
}
