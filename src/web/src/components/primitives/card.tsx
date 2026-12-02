import type { ComponentProps } from "@solidjs/web"
import { merge, omit } from "solid-js"

import { cn } from "~/lib/utils"

// Outrider edits to the generated part (HRW 2.4): the radius is lg, on the
// ladder (HRW 3.4), text sizes are the type steps (HRW 3.5), the title is a
// title-step semibold section head (HRW 5.5), and the surface is bordered
// with --border rather than a foreground ring, so its hairline is the one
// the token test holds to a contrast floor (HRW 5.1, 8.3).

type CardProps = ComponentProps<"div"> & {
  size?: "default" | "sm"
}

const Card = (props: CardProps) => {
  const local = merge({ size: "default" } as const, props)
  const others = omit(props, "class", "size")
  return (
    <div
      class={cn(
        "gap-(--card-spacing) overflow-hidden rounded-lg border bg-card py-(--card-spacing) text-data text-card-foreground [--card-spacing:--spacing(4)] has-data-[slot=card-footer]:pb-0 has-[>img:first-child]:pt-0 data-[size=sm]:[--card-spacing:--spacing(3)] data-[size=sm]:has-data-[slot=card-footer]:pb-0 *:[img:first-child]:rounded-t-lg *:[img:last-child]:rounded-b-lg group/card flex flex-col",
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
      "gap-1 rounded-t-lg px-(--card-spacing) [.border-b]:pb-(--card-spacing) group/card-header @container/card-header grid auto-rows-min items-start has-data-[slot=card-action]:grid-cols-[1fr_auto] has-data-[slot=card-description]:grid-rows-[auto_auto]",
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
    class={cn("text-data text-muted-foreground", props.class)}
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
      "rounded-b-lg border-t bg-muted/50 p-(--card-spacing) flex items-center",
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
