import { CircleAlert, Info, TriangleAlert } from "@lucide/solid"
import type { ComponentProps } from "@solidjs/web"
import { cva, type VariantProps } from "class-variance-authority"
import { Match, omit, Switch } from "solid-js"

import { cn } from "~/lib/utils"

// Outrider edits to the generated part (HRW 2.4): it is the reference dashboard's
// banner. The tones are info, warn and bad (HRW 7.3), replacing default and
// destructive: info is the card at 60% inside the strong rule, warn and bad a
// 6% tint of their tone inside the tone at 40%, with the text in the
// foreground and the description in the muted foreground, the pairs the token
// test measures. The part sets its tone's Lucide icon before the title,
// hidden from screen readers, since the title says what the tone does. The
// radius is the card's (HRW 3.4) and text sizes are the type steps (HRW 3.5).

const alertVariants = cva(
  "group/alert grid gap-0.5 rounded-card border p-3.5 text-left text-prose text-foreground has-data-[slot=alert-action]:relative has-data-[slot=alert-action]:pr-24 has-[>svg]:grid-cols-[auto_1fr] has-[>svg]:gap-x-3 *:[svg]:row-span-2 *:[svg]:size-5 *:[svg]:translate-y-px",
  {
    variants: {
      variant: {
        info: "border-input/80 bg-card/60 *:[svg]:text-muted-foreground",
        warn: "border-warning/40 bg-warning/6 *:[svg]:text-warning",
        bad: "border-destructive/40 bg-destructive/6 *:[svg]:text-destructive",
      },
    },
    defaultVariants: {
      variant: "info",
    },
  },
)

type AlertProps = ComponentProps<"div"> & VariantProps<typeof alertVariants>

const Alert = (props: AlertProps) => {
  const others = omit(props, "class", "variant", "children")
  return (
    <div
      class={cn(alertVariants({ variant: props.variant }), props.class)}
      data-slot="alert"
      role="alert"
      {...others}
    >
      <Switch fallback={<Info aria-hidden="true" />}>
        <Match when={props.variant === "warn"}>
          <TriangleAlert aria-hidden="true" />
        </Match>
        <Match when={props.variant === "bad"}>
          <CircleAlert aria-hidden="true" />
        </Match>
      </Switch>
      {props.children}
    </div>
  )
}

type AlertTitleProps = ComponentProps<"h5">

const AlertTitle = (props: AlertTitleProps) => (
  <h5
    data-slot="alert-title"
    {...props}
    class={cn("font-medium group-has-[>svg]/alert:col-start-2", props.class)}
  />
)

type AlertDescriptionProps = ComponentProps<"div">

const AlertDescription = (props: AlertDescriptionProps) => (
  <div
    data-slot="alert-description"
    {...props}
    class={cn(
      "text-prose text-balance text-muted-foreground md:text-pretty [&_p:not(:last-child)]:mb-4",
      props.class,
    )}
  />
)

type AlertActionProps = ComponentProps<"div">

const AlertAction = (props: AlertActionProps) => (
  <div data-slot="alert-action" {...props} class={cn("absolute top-3 right-3", props.class)} />
)

export {
  Alert,
  AlertAction,
  type AlertActionProps,
  AlertDescription,
  type AlertDescriptionProps,
  type AlertProps,
  AlertTitle,
  type AlertTitleProps,
  alertVariants,
}
