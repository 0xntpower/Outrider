import type { ComponentProps } from "@solidjs/web"
import {
  AlertDialog as SdkAlertDialog,
  AlertDialogBackdrop as SdkAlertDialogBackdrop,
  AlertDialogClose as SdkAlertDialogClose,
  AlertDialogContent as SdkAlertDialogContent,
  AlertDialogDescription as SdkAlertDialogDescription,
  AlertDialogTitle as SdkAlertDialogTitle,
  AlertDialogTrigger as SdkAlertDialogTrigger,
} from "@ui-sdk/solid/alert-dialog"
import { type Component, omit } from "solid-js"
import { Button, type ButtonProps } from "~/components/primitives/button"
import { cn } from "~/lib/utils"

// Outrider edits to the generated part (HRW 2.4): the scrim is the --scrim
// token, the reference modal's navy backdrop, rather than black (HRW 3.6), the surface is the reference dashboard's
// modal, a card with its hairline and 24px of room, 1rem from the viewport's
// edges and at most max-w-md wide, radii are on the ladder (HRW 3.4), the
// title is a title-step semibold head (HRW 5.5), text sizes are the type
// steps (HRW 3.5), the content's outline-none is gone, so the one global
// focus outline shows when focus lands on it (HRW 8.1), Cancel is the ghost
// button, as a dialog's Cancel is in the reference dashboard (HRW 6.1), and the
// footer is the dialog's last row rather than a band, its buttons stacked in
// DOM order on narrow screens, so Cancel, first in focus order, is first on
// screen too (HRW 8.2).

type AlertDialogProps = ComponentProps<typeof SdkAlertDialog>
const AlertDialog: Component<AlertDialogProps> = (props) => <SdkAlertDialog {...props} />
type AlertDialogTriggerProps = Omit<ComponentProps<typeof SdkAlertDialogTrigger>, "class"> & {
  class?: string
}
const AlertDialogTrigger = (props: AlertDialogTriggerProps) => <SdkAlertDialogTrigger {...props} />
type AlertDialogOverlayProps = Omit<ComponentProps<typeof SdkAlertDialogBackdrop>, "class"> & {
  class?: string
}
const AlertDialogOverlay = (props: AlertDialogOverlayProps) => (
  <SdkAlertDialogBackdrop
    {...props}
    class={cn(
      "bg-scrim/70 duration-100 data-ending-style:animate-out data-ending-style:fade-out-0 data-ending-style:fill-mode-forwards supports-backdrop-filter:backdrop-blur-xs data-open:animate-in data-open:fade-in-0 fixed inset-0 isolate z-50",
      props.class,
    )}
  />
)
type AlertDialogContentProps = Omit<ComponentProps<typeof SdkAlertDialogContent>, "class"> & {
  class?: string
} & {
  size?: "default" | "sm"
}
const AlertDialogContent = (props: AlertDialogContentProps) => {
  const others = omit(props, "size")
  return (
    <>
      <AlertDialogOverlay />
      <SdkAlertDialogContent
        data-size={props.size ?? "default"}
        {...others}
        class={cn(
          "group/alert-dialog-content gap-4 rounded-card border bg-popover p-6 text-popover-foreground shadow-xs duration-100 data-ending-style:animate-out data-ending-style:fade-out-0 data-ending-style:fill-mode-forwards data-ending-style:zoom-out-95 data-[size=default]:max-w-md data-[size=sm]:max-w-xs data-open:animate-in data-open:fade-in-0 data-open:zoom-in-95 fixed inset-x-4 top-1/2 z-50 mx-auto grid -translate-y-1/2",
          props.class,
        )}
      />
    </>
  )
}
type AlertDialogHeaderProps = ComponentProps<"div">
const AlertDialogHeader = (props: AlertDialogHeaderProps) => (
  <div
    data-slot="alert-dialog-header"
    {...props}
    class={cn(
      "grid grid-rows-[auto_1fr] place-items-center gap-1 text-center has-data-[slot=alert-dialog-media]:grid-rows-[auto_auto_1fr] has-data-[slot=alert-dialog-media]:gap-x-4 sm:group-data-[size=default]/alert-dialog-content:place-items-start sm:group-data-[size=default]/alert-dialog-content:text-left sm:group-data-[size=default]/alert-dialog-content:has-data-[slot=alert-dialog-media]:grid-rows-[auto_1fr]",
      props.class,
    )}
  />
)
type AlertDialogFooterProps = ComponentProps<"div">
const AlertDialogFooter = (props: AlertDialogFooterProps) => (
  <div
    data-slot="alert-dialog-footer"
    {...props}
    class={cn(
      "mt-2 flex flex-col gap-2 group-data-[size=sm]/alert-dialog-content:grid group-data-[size=sm]/alert-dialog-content:grid-cols-2 sm:flex-row sm:justify-end",
      props.class,
    )}
  />
)
type AlertDialogMediaProps = ComponentProps<"div">
const AlertDialogMedia = (props: AlertDialogMediaProps) => (
  <div
    data-slot="alert-dialog-media"
    {...props}
    class={cn(
      "mb-2 inline-flex size-10 items-center justify-center rounded-md bg-muted sm:group-data-[size=default]/alert-dialog-content:row-span-2 *:[svg:not([class*='size-'])]:size-6",
      props.class,
    )}
  />
)
type AlertDialogTitleProps = Omit<ComponentProps<typeof SdkAlertDialogTitle>, "class"> & {
  class?: string
}
const AlertDialogTitle = (props: AlertDialogTitleProps) => (
  <SdkAlertDialogTitle
    {...props}
    class={cn(
      "text-title font-semibold sm:group-data-[size=default]/alert-dialog-content:group-has-data-[slot=alert-dialog-media]/alert-dialog-content:col-start-2",
      props.class,
    )}
  />
)
type AlertDialogDescriptionProps = Omit<
  ComponentProps<typeof SdkAlertDialogDescription>,
  "class"
> & {
  class?: string
}
const AlertDialogDescription = (props: AlertDialogDescriptionProps) => (
  <SdkAlertDialogDescription
    {...props}
    class={cn(
      "text-prose text-balance text-muted-foreground md:text-pretty *:[a]:underline *:[a]:underline-offset-3 *:[a]:hover:text-foreground",
      props.class,
    )}
  />
)
type AlertDialogActionProps = Omit<ComponentProps<typeof SdkAlertDialogClose>, "class"> & {
  class?: string
} & Pick<ButtonProps, "variant" | "size" | "class">
const AlertDialogAction = (props: AlertDialogActionProps) => {
  const others = omit(props, "variant", "size")
  return (
    <SdkAlertDialogClose
      render={(partProps) => (
        <Button
          {...partProps}
          variant={props.variant ?? "default"}
          size={props.size ?? "default"}
        />
      )}
      value="confirm"
      {...others}
      class={cn("", props.class)}
    />
  )
}
type AlertDialogCancelProps = Omit<ComponentProps<typeof SdkAlertDialogClose>, "class"> & {
  class?: string
} & Pick<ButtonProps, "variant" | "size" | "class">
const AlertDialogCancel = (props: AlertDialogCancelProps) => {
  const others = omit(props, "variant", "size")
  return (
    <SdkAlertDialogClose
      render={(partProps) => (
        <Button
          {...partProps}
          variant={props.variant === undefined ? "ghost" : (props.variant ?? "default")}
          size={props.size ?? "default"}
        />
      )}
      value="cancel"
      {...others}
      class={cn("", props.class)}
    />
  )
}

export {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogMedia,
  AlertDialogOverlay,
  AlertDialogTitle,
  AlertDialogTrigger,
}
