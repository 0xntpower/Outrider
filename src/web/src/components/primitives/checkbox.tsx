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
// is sm, on the ladder (HRW 3.4), and focus is the one global outline (HRW
// 8.1), so the part's own focus ring and outline-none are gone.
type CheckboxProps = Omit<ComponentProps<typeof SdkCheckbox>, "class"> & {
  class?: string
}
const Checkbox = (props: CheckboxProps) => {
  const rest = omit(props, "class", "children")
  return (
    <SdkCheckbox
      {...rest}
      class={cn(
        "flex size-4 items-center justify-center rounded-sm border border-input transition-colors group-has-disabled/field:opacity-50 group-has-[:focus-visible]/field-label:not-data-checked:border-input aria-invalid:border-destructive aria-invalid:ring-3 aria-invalid:ring-destructive/20 aria-invalid:aria-checked:border-primary dark:bg-input/30 dark:aria-invalid:border-destructive/50 dark:aria-invalid:ring-destructive/40 data-checked:border-primary data-checked:bg-primary data-checked:text-primary-foreground group-has-[:focus-visible]/field-label:data-checked:border-primary dark:data-checked:bg-primary group/checkbox peer relative shrink-0 data-disabled:cursor-not-allowed data-disabled:opacity-50",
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
