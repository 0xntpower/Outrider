import { ChevronLeft } from "@lucide/solid"
import type { ParentProps } from "solid-js"

/** A muted link with a back chevron to href, set above a page's title, named
 *  by its children. */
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
