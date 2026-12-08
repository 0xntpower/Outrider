import { createRouter } from "@solidjs/router"
import { QueryClient, QueryClientProvider } from "@tanstack/solid-query"
import { ApiError, ApiTimeoutError } from "~/api/client"
import { Shell } from "~/components/ui/shell"
import { ConnectPage } from "~/pages/connect"
import { NotFound } from "~/pages/not-found"
import { ScanPage } from "~/pages/scan"
import { NewScanPage } from "~/pages/scan-new"
import { SitePage } from "~/pages/site"
import { EditSitePage, NewSitePage } from "~/pages/site-form"
import { SitesList } from "~/pages/sites"

const Router = createRouter({
  routes: [
    { path: "/", component: SitesList },
    { path: "/sites/new", component: NewSitePage },
    { path: "/sites/:id", component: SitePage },
    { path: "/sites/:id/edit", component: EditSitePage },
    { path: "/sites/:id/scans/new", component: NewScanPage },
    { path: "/scans/:id", component: ScanPage },
    { path: "/connect", component: ConnectPage },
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
