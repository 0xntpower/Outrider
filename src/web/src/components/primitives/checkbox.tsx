import { Check, Minus } from "@lucide/solid"
import type { ComponentProps } from "@solidjs/web"
import {
  Checkbox as SdkCheckbox,
  CheckboxIndicator as SdkCheckboxIndicator,
} from "@ui-sdk/solid/checkbox"
import { omit } from "solid-js"

import { cn } from "~/lib/utils"

// Outrider edits to the generated part (HRW 2.4): the icons come from
// @lucide/solid rather than inline SVG copies of them (HRW 2.5), the radius
// is the chip's, on the ladder (HRW 3.4), the edge is the --boundary step on
// the card's fill, as the reference dashboard's checkbox is (HRW 8.4), and focus
// is the one global outline (HRW 8.1), so the part's own focus ring and
// outline-none are gone.
type CheckboxProps = Omit<ComponentProps<typeof SdkCheckbox>, "class"> & {
  class?: string
}
const Checkbox = (props: CheckboxProps) => {
  const rest = omit(props, "class", "children")
  return (
    <SdkCheckbox
      {...rest}
      class={cn(
        "flex size-4 items-center justify-center rounded-chip border border-boundary bg-card transition-colors hover:border-muted-foreground group-has-disabled/field:opacity-50 aria-invalid:border-destructive aria-invalid:aria-checked:border-primary data-checked:border-primary data-checked:bg-primary data-checked:text-primary-foreground group/checkbox peer relative shrink-0 data-disabled:cursor-not-allowed data-disabled:opacity-50",
        props.class,
      )}
    >
      <SdkCheckboxIndicator class="[&>svg]:size-3.5">
        <Check aria-hidden="true" class="group-data-indeterminate/checkbox:hidden" />
        <Minus aria-hidden="true" class="hidden group-data-indeterminate/checkbox:block" />
      </SdkCheckboxIndicator>
    </SdkCheckbox>
  )
}

export { Checkbox, type CheckboxProps }
