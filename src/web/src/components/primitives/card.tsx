import type { ComponentProps } from "@solidjs/web"
import { merge, omit } from "solid-js"

import { cn } from "~/lib/utils"

// Outrider edits to the generated part (HRW 2.4): the surface is the reference
// dashboard's card, the card radius, a --border hairline rather than a
// foreground ring, so its hairline is the one the token test holds to a
// contrast floor, and a flat 1px shadow (HRW 3.4, 5.1, 5.2). Its padding is
// 24px, 16px at sm. It does not clip, so the focus outline of what it holds
// is never cut (HRW 8.1). The title is a title-step semibold section head
// (HRW 5.5) and text sizes are the type steps (HRW 3.5).

type CardProps = ComponentProps<"div"> & {
  size?: "default" | "sm"
}

const Card = (props: CardProps) => {
  const local = merge({ size: "default" } as const, props)
  const others = omit(props, "class", "size")
  return (
    <div
      class={cn(
        "gap-(--card-spacing) rounded-card border bg-card py-(--card-spacing) text-card-foreground shadow-xs [--card-spacing:--spacing(6)] has-data-[slot=card-footer]:pb-0 has-[>img:first-child]:pt-0 data-[size=sm]:[--card-spacing:--spacing(4)] data-[size=sm]:has-data-[slot=card-footer]:pb-0 *:[img:first-child]:rounded-t-card *:[img:last-child]:rounded-b-card group/card flex flex-col",
        local.class,
      )}
      data-size={local.size}
      data-slot="card"
      {...others}
    />
  )
}

const CardHeader = (props: ComponentProps<"div">) => (
  <div
    data-slot="card-header"
    {...props}
    class={cn(
      "gap-1 rounded-t-card px-(--card-spacing) [.border-b]:pb-(--card-spacing) group/card-header @container/card-header grid auto-rows-min items-start has-data-[slot=card-action]:grid-cols-[1fr_auto] has-data-[slot=card-description]:grid-rows-[auto_auto]",
      props.class,
    )}
  />
)

const CardTitle = (props: ComponentProps<"div">) => (
  <div
    data-slot="card-title"
    {...props}
    class={cn("text-title font-semibold group-data-[size=sm]/card:text-prose", props.class)}
  />
)

const CardDescription = (props: ComponentProps<"div">) => (
  <div
    data-slot="card-description"
    {...props}
    class={cn("text-prose text-muted-foreground", props.class)}
  />
)

const CardAction = (props: ComponentProps<"div">) => (
  <div
    data-slot="card-action"
    {...props}
    class={cn("col-start-2 row-span-2 row-start-1 self-start justify-self-end", props.class)}
  />
)

const CardContent = (props: ComponentProps<"div">) => (
  <div data-slot="card-content" {...props} class={cn("px-(--card-spacing)", props.class)} />
)

const CardFooter = (props: ComponentProps<"div">) => (
  <div
    data-slot="card-footer"
    {...props}
    class={cn(
      "rounded-b-card border-t bg-muted/50 p-(--card-spacing) flex items-center",
      props.class,
    )}
  />
)

export {
  Card,
  CardAction,
  CardContent,
  CardDescription,
  CardFooter,
  CardHeader,
  type CardProps,
  CardTitle,
}
