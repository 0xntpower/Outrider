import type { ComponentProps } from "@solidjs/web"
import {
  Radio as SdkRadio,
  RadioGroup as SdkRadioGroup,
  RadioIndicator as SdkRadioIndicator,
} from "@ui-sdk/solid/radio"

import { cn } from "~/lib/utils"

// Outrider edits to the generated part (HRW 2.4): focus is the one global
// outline (HRW 8.1), so the item's own focus ring and outline-none are
// gone. RadioGroupSegment is added: a segmented control is this radio
// group, never a toggle group (HRW 6.5), so a segment is a radio that
// shows its children where the item shows a dot.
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
      "flex size-4 rounded-full border-input group-has-[:focus-visible]/field-label:ring-0 group-has-[:focus-visible]/field-label:not-data-checked:border-input aria-invalid:border-destructive aria-invalid:ring-3 aria-invalid:ring-destructive/20 aria-invalid:aria-checked:border-primary dark:bg-input/30 dark:aria-invalid:border-destructive/50 dark:aria-invalid:ring-destructive/40 data-checked:border-primary data-checked:bg-primary data-checked:text-primary-foreground group-has-[:focus-visible]/field-label:data-checked:border-primary dark:data-checked:bg-primary peer relative aspect-square shrink-0 border data-disabled:opacity-50",
      props.class,
    )}
  >
    <SdkRadioIndicator class="flex size-4 items-center justify-center">
      <span class="absolute top-1/2 left-1/2 size-2 -translate-x-1/2 -translate-y-1/2 rounded-full bg-primary-foreground" />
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
      "inline-flex h-7 items-center justify-center gap-1.5 rounded-sm border border-transparent px-2.5 text-data font-medium whitespace-nowrap text-muted-foreground transition-colors hover:text-foreground data-checked:border-border data-checked:bg-background data-checked:text-foreground data-disabled:opacity-50 [&_svg]:size-4 [&_svg]:shrink-0",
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
