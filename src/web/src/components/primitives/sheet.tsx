import { X } from "@lucide/solid"
import type { ComponentProps } from "@solidjs/web"
import {
  Dialog as SdkDialog,
  DialogBackdrop as SdkDialogBackdrop,
  DialogClose as SdkDialogClose,
  DialogContent as SdkDialogContent,
  DialogDescription as SdkDialogDescription,
  DialogTitle as SdkDialogTitle,
  DialogTrigger as SdkDialogTrigger,
} from "@ui-sdk/solid/dialog"
import { type Component, merge, omit, Show } from "solid-js"
import { Button } from "~/components/primitives/button"
import { cn } from "~/lib/utils"

// Outrider edits to the generated part (HRW 2.4): the close icon is Lucide's
// X through @lucide/solid rather than an inline copy of its SVG (HRW 2.5),
// the scrim is the ground colour rather than black (HRW 3.6), as the alert
// dialog's is, the panel is the card surface with its hairline and no deep
// shadow (HRW 5.2), the side panels are at most max-w-xs wide, it has no
// transition, since it defined no motion to run (HRW 9.1), and text sizes are
// the type steps (HRW 3.5).

type SheetProps = ComponentProps<typeof SdkDialog>
const Sheet: Component<SheetProps> = (props) => <SdkDialog {...props} />
type SheetTriggerProps = Omit<ComponentProps<typeof SdkDialogTrigger>, "class"> & {
  class?: string
}
const SheetTrigger = (props: SheetTriggerProps) => <SdkDialogTrigger {...props} />
type SheetCloseProps = Omit<ComponentProps<typeof SdkDialogClose>, "class"> & {
  class?: string
}
const SheetClose = (props: SheetCloseProps) => <SdkDialogClose {...props} />
type SheetOverlayProps = Omit<ComponentProps<typeof SdkDialogBackdrop>, "class"> & {
  class?: string
}
const SheetOverlay = (props: SheetOverlayProps) => (
  <SdkDialogBackdrop
    {...props}
    class={cn(
      "bg-background/70 supports-backdrop-filter:backdrop-blur-xs fixed inset-0 isolate z-50",
      props.class,
    )}
  />
)
type SheetContentProps = Omit<ComponentProps<typeof SdkDialogContent>, "class"> & {
  class?: string
  "data-slot"?: string
} & {
  side?: "top" | "right" | "bottom" | "left"
  showCloseButton?: boolean
}
const SheetContent = (props: SheetContentProps) => {
  const others = omit(props, "children", "side", "showCloseButton", "render", "data-slot")
  const renderContent: SheetContentProps["render"] = (part, state) => {
    const attributes = merge(part, () => ({
      "data-slot": props["data-slot"] ?? "sheet-content",
    }))
    return props.render ? props.render(attributes, state) : <div {...attributes} />
  }
  return (
    <>
      <SheetOverlay />
      <SdkDialogContent
        data-side={props.side ?? "right"}
        {...others}
        class={cn(
          "fixed z-50 flex flex-col gap-4 bg-card bg-clip-padding text-prose text-card-foreground data-[side=bottom]:inset-x-0 data-[side=bottom]:bottom-0 data-[side=bottom]:h-auto data-[side=bottom]:border-t data-[side=left]:inset-y-0 data-[side=left]:left-0 data-[side=left]:h-full data-[side=left]:w-3/4 data-[side=left]:max-w-xs data-[side=left]:border-r data-[side=right]:inset-y-0 data-[side=right]:right-0 data-[side=right]:h-full data-[side=right]:w-3/4 data-[side=right]:max-w-xs data-[side=right]:border-l data-[side=top]:inset-x-0 data-[side=top]:top-0 data-[side=top]:h-auto data-[side=top]:border-b",
          props.class,
        )}
        render={renderContent}
      >
        {props.children}
        <Show when={props.showCloseButton !== false}>
          <SdkDialogClose
            render={(partProps) => <Button {...partProps} variant="ghost" size="icon-sm" />}
            class="absolute top-3 right-3"
          >
            <X aria-hidden="true" />
            <span class="sr-only">Close</span>
          </SdkDialogClose>
        </Show>
      </SdkDialogContent>
    </>
  )
}
type SheetHeaderProps = ComponentProps<"div">
const SheetHeader = (props: SheetHeaderProps) => (
  <div data-slot="sheet-header" {...props} class={cn("gap-0.5 p-4 flex flex-col", props.class)} />
)
type SheetFooterProps = ComponentProps<"div">
const SheetFooter = (props: SheetFooterProps) => (
  <div
    data-slot="sheet-footer"
    {...props}
    class={cn("gap-2 p-4 mt-auto flex flex-col", props.class)}
  />
)
type SheetTitleProps = Omit<ComponentProps<typeof SdkDialogTitle>, "class"> & {
  class?: string
}
const SheetTitle = (props: SheetTitleProps) => (
  <SdkDialogTitle {...props} class={cn("text-title font-semibold text-foreground", props.class)} />
)
type SheetDescriptionProps = Omit<ComponentProps<typeof SdkDialogDescription>, "class"> & {
  class?: string
}
const SheetDescription = (props: SheetDescriptionProps) => (
  <SdkDialogDescription {...props} class={cn("text-prose text-muted-foreground", props.class)} />
)

export {
  Sheet,
  SheetClose,
  SheetContent,
  SheetDescription,
  SheetFooter,
  SheetHeader,
  SheetTitle,
  SheetTrigger,
}
