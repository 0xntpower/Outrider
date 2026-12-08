import { Bot, Globe, Menu } from "@lucide/solid"
import { useLocation } from "@solidjs/router"
import { useQuery, useQueryClient } from "@tanstack/solid-query"
import {
  createEffect,
  createMemo,
  createSignal,
  For,
  Match,
  onSettled,
  type ParentProps,
  Repeat,
  Switch,
} from "solid-js"
import { apiFetch } from "~/api/client"
import { getScan, scanKey } from "~/api/scans"
import { listSites, sitesKey } from "~/api/sites"
import { isHealth, type Site } from "~/api/types"
import { Button as PrimitiveButton } from "~/components/primitives/button"
import { Sheet, SheetContent, SheetTitle, SheetTrigger } from "~/components/primitives/sheet"
import { Skeleton } from "~/components/primitives/skeleton"
import { Button } from "~/components/ui/button"
import { TrailSlot } from "~/components/ui/page-trail"
import { TextLink } from "~/components/ui/text-link"
import { ThemeControl } from "~/components/ui/theme-control"
import { cn } from "~/lib/utils"
import { createThemeChoice, type Theme } from "~/theme"
import markUrl from "../../../../../assets/outrider.svg"

// A nav entry, the reference dashboard's: the secondary foreground, the muted
// fill on hover, and the primary on its 10% tint for the current one. The
// outline sits inside the entry, since the nav scrolls and would clip it
// (HRW 8.1).
const navItem =
  "flex min-w-0 items-center gap-3 rounded-lg px-3 py-2 text-data font-medium text-secondary-foreground transition-colors focus-visible:-outline-offset-2 pointer-coarse:min-h-11 [&:not([aria-current])]:hover:bg-muted [&:not([aria-current])]:hover:text-foreground [&[aria-current]]:bg-primary/10 [&[aria-current]]:text-primary [&>svg]:size-4 [&>svg]:shrink-0"

const sitePath = /^\/sites\/(\d+)(\/.+)?\/?$/
const scanPath = /^\/scans\/(\d+)\/?$/

/** The site the page in view is about: its own page, or a page under it. */
type CurrentSite = { id: number; ownPage: boolean }

/**
 * The application's chrome (HRW 5.1), the reference dashboard's shell: from md a
 * rail beside the page with the mark, Sites and the saved sites under it,
 * and the connect page's link, the theme control and the version at its
 * foot, and at every width a
 * top bar over the page, its rule level with the rail header's, holding the
 * page's trail, and below md the button that opens the same rail in a
 * drawer. The page region is the one that scrolls, and it owns the gutter.
 * The theme choice is held here, so the rail and the drawer show the same
 * one.
 */
export function Shell(props: ParentProps) {
  const location = useLocation()
  const [theme, chooseTheme] = createThemeChoice()
  const [drawerOpen, setDrawerOpen] = createSignal(false)
  // The list each page's PageTrail lands in, made once with the shell.
  const trailSlot = (<ol class="flex min-w-0 items-center gap-2" />) as HTMLOListElement
  let main: HTMLElement | undefined
  // The window never scrolls in the shell, the page region does, so a new
  // page has to be taken to its top by hand.
  createEffect(
    () => location.pathname,
    () => {
      if (main !== undefined) main.scrollTop = 0
    },
  )
  // Widening past md swaps the drawer for the rail. The drawer closes for
  // real, so no scrim or held focus is left behind a hidden panel.
  onSettled(() => {
    const wide = window.matchMedia("(min-width: 48rem)")
    const close = (event: MediaQueryListEvent) => {
      if (event.matches) setDrawerOpen(false)
    }
    wide.addEventListener("change", close)
    return () => wide.removeEventListener("change", close)
  })
  return (
    <div class="flex h-dvh overflow-hidden">
      {/* A button, not a link to #main: the router takes a link's click and
          would navigate to the fragment without moving focus there. */}
      <button
        type="button"
        class="sr-only focus:not-sr-only focus:fixed focus:top-3 focus:left-3 focus:z-50 focus:rounded-lg focus:border focus:bg-card focus:px-4 focus:py-2 focus:text-data focus:font-medium"
        onClick={() => main?.focus()}
      >
        Skip to content
      </button>
      <div class="hidden w-64 shrink-0 flex-col border-r bg-card md:flex">
        <Rail theme={theme()} onTheme={chooseTheme} />
      </div>
      <div class="flex min-w-0 flex-1 flex-col">
        <header class="flex h-14 shrink-0 items-center gap-2 border-b bg-card px-4 text-data sm:px-6 md:h-16 lg:px-8">
          <Sheet open={drawerOpen()} onOpenChange={(open) => setDrawerOpen(open)}>
            <SheetTrigger
              render={(trigger) => (
                <PrimitiveButton
                  {...trigger}
                  variant="ghost"
                  size="icon"
                  class="-ml-2 text-muted-foreground md:hidden"
                  aria-label="Open navigation"
                />
              )}
            >
              <Menu aria-hidden="true" class="size-5" />
            </SheetTrigger>
            <SheetContent side="left" class="gap-0">
              <SheetTitle class="sr-only">Navigation</SheetTitle>
              <Rail theme={theme()} onTheme={chooseTheme} onNavigate={() => setDrawerOpen(false)} />
            </SheetContent>
          </Sheet>
          <nav aria-label="Breadcrumb" class="min-w-0 flex-1">
            {trailSlot}
          </nav>
        </header>
        <main
          id="main"
          ref={main}
          tabindex="-1"
          class="relative flex-1 overflow-y-auto overscroll-contain p-4 focus-visible:-outline-offset-2 sm:p-6 lg:p-8"
        >
          <TrailSlot value={trailSlot}>
            <div class="mx-auto flex w-full max-w-7xl flex-col gap-6">{props.children}</div>
          </TrailSlot>
        </main>
      </div>
    </div>
  )
}

/** The rail's content, drawn beside the page and in the drawer. onNavigate
 *  is the drawer's, which closes it when a link is followed. */
function Rail(props: { theme: Theme; onTheme: (theme: Theme) => void; onNavigate?: () => void }) {
  const location = useLocation()
  const scanId = () => {
    const match = scanPath.exec(location.pathname)
    return match === null ? undefined : Number(match[1])
  }
  // The scan in view, as its page loaded it, for the site it belongs to.
  // Disabled, so it only reads what the page fetched and never fetches.
  const scan = useQuery(() => ({
    queryKey: scanKey(scanId() ?? 0),
    queryFn: ({ queryKey }) => getScan(queryKey[1]),
    enabled: false,
  }))
  const current = (): CurrentSite | undefined => {
    const site = sitePath.exec(location.pathname)
    if (site !== null) return { id: Number(site[1]), ownPage: site[2] === undefined }
    if (scanId() !== undefined && (scan.isSuccess || scan.isRefetchError)) {
      return { id: scan.data.site_id, ownPage: false }
    }
    return undefined
  }
  const sitesCurrent = () => {
    if (location.pathname === "/") return "page"
    return location.pathname === "/sites/new" ? "true" : undefined
  }
  return (
    <div class="flex min-h-0 flex-1 flex-col">
      <div class="flex h-14 shrink-0 items-center border-b px-5 md:h-16">
        <a
          href="/"
          class="flex items-center gap-2.5 text-title font-semibold"
          onClick={() => props.onNavigate?.()}
        >
          <img src={markUrl} alt="" class="size-6" />
          Outrider
        </a>
      </div>
      <nav aria-label="Main" class="flex min-h-0 flex-1 flex-col gap-1 overflow-y-auto p-4 pt-6">
        <a
          href="/"
          aria-current={sitesCurrent()}
          class={navItem}
          onClick={() => props.onNavigate?.()}
        >
          <Globe aria-hidden="true" />
          Sites
        </a>
        <SiteList current={current()} onNavigate={() => props.onNavigate?.()} />
      </nav>
      <div class="flex shrink-0 flex-col gap-3 border-t p-4">
        {/* The reference panel's connect link, at the foot. Its page belongs to
            no section, so there the nav marks no entry current. */}
        <TextLink
          href="/connect"
          class="flex w-fit items-center gap-2 text-mini"
          onClick={() => props.onNavigate?.()}
        >
          <Bot aria-hidden="true" class="size-3.5" />
          Connect an agent
        </TextLink>
        <ThemeControl theme={props.theme} onChange={(theme) => props.onTheme(theme)} />
        <Version />
      </div>
    </div>
  )
}

/** The saved sites under Sites, in the server's order, the one the page is
 *  about marked current: the page itself, or "true" on a page under it. */
function SiteList(props: { current: CurrentSite | undefined; onNavigate: () => void }) {
  const queryClient = useQueryClient()
  const sites = useQuery(() => ({ queryKey: sitesKey, queryFn: listSites }))
  // The list as the query's cache holds it, read when the query's data last
  // landed (dataUpdatedAt, a plain field of its state), not through
  // sites.data. solid-query's data turns pending while the list is read
  // again, and a pending reader holds every transition it takes part in: a
  // navigation, which moves the current entry, and a save or delete, whose
  // own read of the list runs inside it. The rail is on every page, so it
  // must never hold one.
  const list = createMemo(() =>
    sites.dataUpdatedAt === 0 ? undefined : queryClient.getQueryData<Site[]>(sitesKey),
  )
  const currentOf = (id: number) => {
    if (props.current?.id !== id) return undefined
    return props.current.ownPage ? "page" : "true"
  }
  return (
    <Switch>
      <Match when={sites.isPending}>
        <div aria-hidden="true" class="flex flex-col gap-3 py-2.5 pr-3 pl-10">
          <Repeat count={3}>{() => <Skeleton class="h-4 w-full" />}</Repeat>
        </div>
      </Match>
      <Match when={sites.isLoadingError}>
        <div class="flex items-center justify-between gap-2 py-1 pl-10 text-data text-muted-foreground">
          <span>Sites not loaded.</span>
          <Button
            variant="secondary"
            size="sm"
            aria-label="Retry loading the sites"
            busy={sites.fetchStatus === "fetching"}
            onClick={() => sites.refetch()}
          >
            Retry
          </Button>
        </div>
      </Match>
      {/* A failed background refetch keeps the sites the query holds. */}
      <Match when={list()?.length === 0}>
        <p class="py-2 pr-3 pl-10 text-data text-muted-foreground">No sites saved.</p>
      </Match>
      <Match when={list()}>
        <ul class="flex flex-col gap-0.5">
          <For each={list()} keyed={(site) => site.id}>
            {(site) => (
              <li class="flex">
                <a
                  href={`/sites/${site().id}`}
                  aria-current={currentOf(site().id)}
                  class={cn(navItem, "flex-1 pl-10")}
                  onClick={() => props.onNavigate()}
                >
                  <span class="truncate">{site().name}</span>
                </a>
              </li>
            )}
          </For>
        </ul>
      </Match>
    </Switch>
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
        <Skeleton class="h-4 w-12" />
      </Match>
      <Match when={health.isError}>
        <span class="flex items-center justify-between gap-1 text-mini text-muted-foreground">
          Health check failed
          <Button
            variant="secondary"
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
