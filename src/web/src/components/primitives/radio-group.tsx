import type { ComponentProps } from "@solidjs/web"
import {
  Radio as SdkRadio,
  RadioGroup as SdkRadioGroup,
  RadioIndicator as SdkRadioIndicator,
} from "@ui-sdk/solid/radio"

import { cn } from "~/lib/utils"

// Outrider edits to the generated part (HRW 2.4): focus is the one global
// outline (HRW 8.1), so the item's own focus ring and outline-none are
// gone, and the item is the reference dashboard's radio: the --boundary edge on
// the card's fill (HRW 8.4), turning primary with a primary dot when chosen.
// RadioGroupSegment is added: a segmented control is this radio group, never
// a toggle group (HRW 6.5), so a segment is a radio that shows its children
// where the item shows a dot. It is a segment of the reference dashboard's
// segmented control, the chosen one a 15% primary tint with the primary as
// text, and under a coarse pointer it grows to 44 px.
type RadioGroupProps = Omit<ComponentProps<typeof SdkRadioGroup>, "class"> & {
  class?: string
}
const RadioGroup = (props: RadioGroupProps) => (
  <SdkRadioGroup {...props} class={cn("grid gap-2 w-full", props.class)} />
)
type RadioGroupItemProps = Omit<ComponentProps<typeof SdkRadio>, "class"> & {
  class?: string
}
const RadioGroupItem = (props: RadioGroupItemProps) => (
  <SdkRadio
    {...props}
    class={cn(
      "flex size-4 rounded-full border border-boundary bg-card transition-colors hover:border-muted-foreground aria-invalid:border-destructive aria-invalid:aria-checked:border-primary data-checked:border-primary peer relative aspect-square shrink-0 data-disabled:opacity-50",
      props.class,
    )}
  >
    <SdkRadioIndicator class="flex size-4 items-center justify-center">
      <span class="absolute top-1/2 left-1/2 size-2 -translate-x-1/2 -translate-y-1/2 rounded-full bg-primary" />
    </SdkRadioIndicator>
  </SdkRadio>
)
type RadioGroupSegmentProps = Omit<ComponentProps<typeof SdkRadio>, "class"> & {
  class?: string
}
const RadioGroupSegment = (props: RadioGroupSegmentProps) => (
  <SdkRadio
    {...props}
    class={cn(
      "inline-flex items-center justify-center gap-1.5 rounded-md px-3 py-1.5 text-data font-medium whitespace-nowrap text-muted-foreground transition-colors hover:text-secondary-foreground pointer-coarse:min-h-11 data-checked:bg-primary/15 data-checked:text-primary data-checked:ring-1 data-checked:ring-primary/25 data-checked:ring-inset data-disabled:opacity-50 [&_svg]:size-4 [&_svg]:shrink-0",
      props.class,
    )}
  />
)

export {
  RadioGroup,
  RadioGroupItem,
  type RadioGroupItemProps,
  type RadioGroupProps,
  RadioGroupSegment,
  type RadioGroupSegmentProps,
}
