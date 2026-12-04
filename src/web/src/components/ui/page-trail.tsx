import { ChevronRight } from "@lucide/solid"
import { type JSX, Portal } from "@solidjs/web"
import { createContext, For, Show, useContext } from "solid-js"
import { cn } from "~/lib/utils"

/** One step of a page's trail: a page above it, linked by href, or without
 *  href the page itself. */
export type Crumb = { label: JSX.Element; href?: string }

/** The crumb every page under the sites list starts its trail with. */
export const sitesCrumb: Crumb = { label: "Sites", href: "/" }

/** The top bar's list a PageTrail lands in, or undefined outside the shell. */
export const TrailSlot = createContext<HTMLElement | undefined>(undefined)

/**
 * The page's trail, drawn in the top bar's breadcrumb (HRW 5.1), as the
 * reference dashboard's PageTrail is: the page says where it sits, so a crumb
 * can name a site the page has loaded. A page renders one, its own crumb
 * last, or only the crumbs above it while it has no title to give. Below sm
 * only the page's own crumb shows, as the bar has no room for the rest.
 */
export function PageTrail(props: { crumbs: Crumb[] }) {
  const slot = useContext(TrailSlot)
  if (slot === undefined) return undefined
  return (
    <Portal mount={slot}>
      <For each={props.crumbs}>
        {(crumb, index) => (
          <li
            class={cn(
              "flex min-w-0 items-center gap-2",
              crumb.href !== undefined && "max-sm:hidden",
            )}
          >
            <Show when={index() > 0}>
              <ChevronRight
                aria-hidden="true"
                class="size-3.5 shrink-0 text-muted-foreground max-sm:hidden"
              />
            </Show>
            <Show
              when={crumb.href}
              fallback={
                <span aria-current="page" class="truncate font-medium text-foreground">
                  {crumb.label}
                </span>
              }
            >
              {(href) => (
                <a
                  href={href()}
                  class="-mx-1.5 -my-0.5 truncate rounded-md px-1.5 py-0.5 text-muted-foreground transition-colors hover:bg-muted hover:text-foreground"
                >
                  {crumb.label}
                </a>
              )}
            </Show>
          </li>
        )}
      </For>
    </Portal>
  )
}
