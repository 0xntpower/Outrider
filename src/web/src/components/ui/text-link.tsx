import type { ComponentProps } from "@solidjs/web"
import { omit } from "solid-js"
import { cn } from "~/lib/utils"

/** A link in running text, the reference dashboard's: the primary with its
 *  underline showing at rest, faint, and at full strength on hover, so a
 *  link never rests on colour alone (HRW 8.5). */
export function TextLink(props: ComponentProps<"a">) {
  const rest = omit(props, "class")
  return (
    <a
      {...rest}
      class={cn(
        "text-primary underline decoration-primary/40 underline-offset-2 transition-colors hover:decoration-current",
        props.class,
      )}
    />
  )
}
