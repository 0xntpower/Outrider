import { ChevronLeft } from "@lucide/solid"
import type { ParentProps } from "solid-js"

/** The link above a page's title back to the page it was reached from. */
export function BackLink(props: ParentProps<{ href: string }>) {
  return (
    <a
      href={props.href}
      class="flex w-fit items-center gap-1 text-data text-muted-foreground hover:text-foreground"
    >
      <ChevronLeft class="size-4" aria-hidden="true" />
      {props.children}
    </a>
  )
}
