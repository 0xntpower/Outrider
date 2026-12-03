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
      <ChevronLeft class="size-4 shrink-0" aria-hidden="true" />
      {/* A site's name may be one long word, and only anywhere lowers the
          min-content width a flex item keeps. */}
      <span class="min-w-0 wrap-anywhere">{props.children}</span>
    </a>
  )
}
