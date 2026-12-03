import type { ComponentProps } from "@solidjs/web"
import { omit } from "solid-js"

import { cn } from "~/lib/utils"

// Outrider edits to the generated part (HRW 2.4): the reference dashboard's
// field, its edge the --boundary step, which holds 3:1 against the card, the
// page and the muted fill (HRW 8.4), on the card's fill, and a one-step lift
// to the muted fill while focused. Focus is the one global outline (HRW 8.1),
// so the part's own focus ring and outline-none are gone, and an invalid
// field recolours its edge alone. Text sizes are the type steps (HRW 3.5).

type TextareaProps = ComponentProps<"textarea">

const Textarea = (props: TextareaProps) => {
  const others = omit(props, "class", "rows")
  return (
    <textarea
      data-slot="textarea"
      class={cn(
        "flex min-h-16 w-full rounded-lg border border-boundary bg-card px-3 py-2 text-prose text-foreground transition-colors placeholder:text-muted-foreground focus:bg-muted aria-invalid:border-destructive disabled:cursor-not-allowed disabled:opacity-50",
        props.rows == null && "field-sizing-content",
        props.class,
      )}
      rows={props.rows}
      {...others}
    />
  )
}

export { Textarea, type TextareaProps }
