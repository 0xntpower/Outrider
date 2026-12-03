import type { ComponentProps } from "@solidjs/web"

import { cn } from "~/lib/utils"

// Outrider edit to the generated part (HRW 2.4): text sizes are the type
// steps (HRW 3.5).

type LabelProps = ComponentProps<"label">

const Label = (props: LabelProps) => (
  // biome-ignore lint/a11y/noLabelWithoutControl: a generic part, whose caller passes for through the spread or nests the control inside
  <label
    data-slot="label"
    {...props}
    class={cn(
      "gap-2 text-data leading-none font-medium group-data-[disabled=true]:opacity-50 peer-disabled:opacity-50 flex items-center select-none group-data-[disabled=true]:pointer-events-none peer-disabled:cursor-not-allowed",
      props.class,
    )}
  />
)

export { Label, type LabelProps }
