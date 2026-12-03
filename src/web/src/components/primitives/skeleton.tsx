import type { ComponentProps } from "@solidjs/web"

import { cn } from "~/lib/utils"

// Outrider edit to the generated part (HRW 2.4): the reference dashboard's
// skeleton, the hairline at 60% on the chip radius (HRW 3.4).

const Skeleton = (props: ComponentProps<"div">) => (
  <div
    data-slot="skeleton"
    {...props}
    class={cn("rounded-chip bg-border/60 animate-pulse", props.class)}
  />
)

export { Skeleton }
