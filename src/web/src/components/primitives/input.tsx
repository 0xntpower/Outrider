import type { ComponentProps } from "@solidjs/web"

import { cn } from "~/lib/utils"

// Outrider edits to the generated part (HRW 2.4): the reference dashboard's
// field, its edge the --boundary step, which holds 3:1 against the card, the
// page and the muted fill (HRW 8.4), on the card's fill, and a one-step lift
// to the muted fill while focused. Focus is the one global outline (HRW 8.1),
// so the part's own focus ring and outline-none are gone, and an invalid
// field recolours its edge alone. Under a coarse pointer it grows to 44 px,
// as every control does. Text sizes are the type steps (HRW 3.5).

type InputProps = ComponentProps<"input">

const Input = (props: InputProps) => (
  <input
    data-slot="input"
    {...props}
    class={cn(
      "w-full min-w-0 rounded-lg border border-boundary bg-card px-3 py-2 text-prose leading-5 text-foreground transition-colors pointer-coarse:min-h-11 file:h-6 file:text-data file:font-medium placeholder:text-muted-foreground focus:bg-muted aria-invalid:border-destructive file:inline-flex file:border-0 file:bg-transparent file:text-foreground disabled:pointer-events-none disabled:cursor-not-allowed disabled:opacity-50",
      props.class,
    )}
  />
)

export { Input, type InputProps }
