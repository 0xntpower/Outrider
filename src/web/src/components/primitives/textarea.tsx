import type { ComponentProps } from "@solidjs/web"
import { omit } from "solid-js"

import { cn } from "~/lib/utils"

// Outrider edits to the generated part (HRW 2.4): focus is the one global
// outline (HRW 8.1), so the part's own focus ring and outline-none are gone,
// and text sizes are the type steps (HRW 3.5).

type TextareaProps = ComponentProps<"textarea">

const Textarea = (props: TextareaProps) => {
  const others = omit(props, "class", "rows")
  return (
    <textarea
      data-slot="textarea"
      class={cn(
        "rounded-lg border border-input bg-transparent px-2.5 py-2 text-prose transition-colors disabled:bg-input/50 aria-invalid:border-destructive aria-invalid:ring-3 aria-invalid:ring-destructive/20 md:text-data dark:bg-input/30 dark:disabled:bg-input/80 dark:aria-invalid:border-destructive/50 dark:aria-invalid:ring-destructive/40 flex min-h-16 w-full placeholder:text-muted-foreground disabled:cursor-not-allowed disabled:opacity-50",
        props.rows == null && "field-sizing-content",
        props.class,
      )}
      rows={props.rows}
      {...others}
    />
  )
}

export { Textarea, type TextareaProps }
