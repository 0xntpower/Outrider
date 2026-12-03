import { ChevronDown } from "@lucide/solid"
import type { ComponentProps, JSX } from "@solidjs/web"
import {
  Accordion as SdkAccordion,
  AccordionHeader as SdkAccordionHeader,
  AccordionItem as SdkAccordionItem,
  AccordionPanel as SdkAccordionPanel,
  AccordionTrigger as SdkAccordionTrigger,
} from "@ui-sdk/solid/accordion"
import { merge, omit } from "solid-js"

import { cn } from "~/lib/utils"

// Outrider edits to the generated part (HRW 2.4): the chevron is Lucide's
// ChevronDown through @lucide/solid rather than an inline copy of its SVG
// (HRW 2.5), and its turn names its property (HRW 9.2). Focus is the one
// global outline (HRW 8.1), so the trigger's own focus ring and outline-none
// are gone, its transition names its properties (HRW 9.2), and text sizes
// are the type steps (HRW 3.5). A trigger is a row of a list, so it lifts to
// a half muted fill on hover rather than underlining, and the panel leaves a
// link to style itself. No accordion keyframes exist in the token layer, so
// the panel has no open or close animation: the classes that named them are
// gone, and it neither clips nor takes the measured --accordion-panel-height,
// a clip that would cut the focus outline of what the panel holds (HRW 8.1).

type AccordionProps = Omit<ComponentProps<typeof SdkAccordion>, "class" | "children"> & {
  children?: JSX.Element
  class?: string
}
const Accordion = (props: AccordionProps) => (
  <SdkAccordion {...props} class={cn("flex w-full flex-col", props.class)} />
)
type AccordionItemProps = Omit<ComponentProps<typeof SdkAccordionItem>, "class" | "children"> & {
  children?: JSX.Element
  class?: string
}
const AccordionItem = (props: AccordionItemProps) => (
  <SdkAccordionItem {...props} class={cn("not-last:border-b", props.class)} />
)
type AccordionTriggerProps = Omit<
  ComponentProps<typeof SdkAccordionTrigger>,
  "class" | "children"
> & { children?: JSX.Element; class?: string }
const AccordionTrigger = (props: AccordionTriggerProps) => {
  const others = omit(props, "class", "children", "render")
  const renderTrigger: AccordionTriggerProps["render"] = (part, state) => {
    const attributes = merge(part, () => ({
      tabindex: state.disabled ? -1 : part.tabindex,
    }))
    return props.render ? props.render(attributes, state) : <button {...attributes} />
  }
  return (
    <SdkAccordionHeader class="flex">
      <SdkAccordionTrigger
        class={cn(
          "group/accordion-trigger rounded-lg py-3 text-left text-data font-medium hover:bg-muted/50 **:data-[slot=accordion-trigger-icon]:ml-auto **:data-[slot=accordion-trigger-icon]:size-4 **:data-[slot=accordion-trigger-icon]:text-muted-foreground relative flex flex-1 items-start justify-between border border-transparent transition-colors disabled:pointer-events-none disabled:opacity-50 data-disabled:pointer-events-none data-disabled:opacity-50",
          props.class,
        )}
        {...others}
        render={renderTrigger}
      >
        {props.children}
        <ChevronDown
          aria-hidden="true"
          class="pointer-events-none shrink-0 transition-transform duration-300 group-aria-expanded/accordion-trigger:rotate-180"
          data-slot="accordion-trigger-icon"
        />
      </SdkAccordionTrigger>
    </SdkAccordionHeader>
  )
}
type AccordionContentProps = Omit<
  ComponentProps<typeof SdkAccordionPanel>,
  "class" | "children"
> & {
  children?: JSX.Element
  class?: string
}
const AccordionContent = (props: AccordionContentProps) => {
  const others = omit(props, "class", "children")
  return (
    <SdkAccordionPanel class="text-data" {...others}>
      <div
        class={cn("pt-0 pb-4 [&_p:not(:last-child)]:mb-4", props.class)}
        data-slot="accordion-content-inner"
      >
        {props.children}
      </div>
    </SdkAccordionPanel>
  )
}

export { Accordion, AccordionContent, AccordionItem, AccordionTrigger }
