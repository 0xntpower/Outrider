import { type ComponentProps, dynamic, type JSX, type ValidComponent } from "@solidjs/web"
import { cva, type VariantProps } from "class-variance-authority"
import { isStatic, omit } from "solid-js"

import { cn } from "~/lib/utils"

// Outrider edits to the generated part (HRW 2.4): the variants are the four
// filled tones ok, warn, bad and muted (HRW 6.3), the radius is full (HRW
// 3.4), the text is the mini step (HRW 3.5), the transition names its
// property (HRW 9.2), and the part draws no focus ring of its own (HRW 8.1).

type PolymorphicProps<T extends ValidComponent, P> = Omit<P, "as" | "class" | "children"> &
  Omit<ComponentProps<T>, keyof P | "as" | "class" | "children" | "onChange"> & {
    as?: T
    class?: string | undefined
    children?: JSX.Element
  }

const badgeVariants = cva(
  "group/badge h-5 gap-1 rounded-full border border-transparent px-2 py-0.5 text-mini font-medium has-data-[icon=inline-end]:pr-1.5 has-data-[icon=inline-start]:pl-1.5 [&>svg]:size-3! inline-flex w-fit shrink-0 items-center justify-center overflow-hidden whitespace-nowrap transition-colors [&_svg]:pointer-events-none",
  {
    variants: {
      variant: {
        ok: "bg-success text-success-foreground",
        warn: "bg-warning text-warning-foreground",
        bad: "bg-destructive text-destructive-foreground",
        muted: "bg-muted text-muted-foreground",
      },
    },
    defaultVariants: {
      variant: "muted",
    },
  },
)

type BadgeProps<T extends ValidComponent = "span"> = PolymorphicProps<T, ComponentProps<"span">> &
  VariantProps<typeof badgeVariants> &
  Pick<ComponentProps<T>, "class">

const Badge = <T extends ValidComponent = "span">(props: BadgeProps<T>) => {
  const others = omit(props as BadgeProps, "class", "as", "variant")
  const Comp = dynamic(() => props.as ?? "span", {
    static: isStatic(props, "as"),
  })
  return (
    <Comp
      class={cn(badgeVariants({ variant: props.variant }), props.class)}
      data-slot="badge"
      data-variant={props.variant}
      {...others}
    />
  )
}

export { Badge, type BadgeProps, badgeVariants }
