import type { ComponentProps } from "@solidjs/web"

import { cn } from "~/lib/utils"

// Outrider edits to the generated part (HRW 2.4): focus is the one global
// outline (HRW 8.1), so the part's own focus ring and outline-none are gone,
// and text sizes are the type steps (HRW 3.5).

type InputProps = ComponentProps<"input">

const Input = (props: InputProps) => (
  <input
    data-slot="input"
    {...props}
    class={cn(
      "h-8 rounded-lg border border-input bg-transparent px-2.5 py-1 text-prose transition-colors file:h-6 file:text-data file:font-medium disabled:bg-input/50 aria-invalid:border-destructive aria-invalid:ring-3 aria-invalid:ring-destructive/20 md:text-data dark:bg-input/30 dark:disabled:bg-input/80 dark:aria-invalid:border-destructive/50 dark:aria-invalid:ring-destructive/40 w-full min-w-0 file:inline-flex file:border-0 file:bg-transparent file:text-foreground placeholder:text-muted-foreground disabled:pointer-events-none disabled:cursor-not-allowed disabled:opacity-50",
      props.class,
    )}
  />
)

export { Input, type InputProps }
