import { createRouter } from "@solidjs/router"
import { QueryClient, QueryClientProvider } from "@tanstack/solid-query"
import type { ParentProps } from "solid-js"
import { ThemeControl } from "~/components/ui/theme-control"
import { NotFound } from "~/pages/not-found"
import { Overview } from "~/pages/overview"
import markUrl from "../../../assets/outrider.svg"

const Router = createRouter({
  routes: [
    { path: "/", component: Overview },
    { path: "*404", component: NotFound },
  ],
})

/** The application: server state, routing, and the chrome around every page. */
export function App() {
  // One client per mounted app, so nothing cached outlives it.
  const queryClient = new QueryClient()
  return (
    <QueryClientProvider client={queryClient}>
      <Router>{(route) => <Shell>{route.children}</Shell>}</Router>
    </QueryClientProvider>
  )
}

function Shell(props: ParentProps) {
  return (
    <div class="min-h-dvh">
      <header class="flex items-center justify-between gap-4 border-b px-4 py-3 md:px-6">
        <div class="flex items-center gap-2 text-title font-semibold">
          <img src={markUrl} alt="" class="size-6" />
          Outrider
        </div>
        <ThemeControl />
      </header>
      <main class="mx-auto flex max-w-3xl flex-col gap-6 px-4 py-8 md:px-6">{props.children}</main>
    </div>
  )
}
