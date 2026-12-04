import { type ComponentProps, dynamic, type JSX, type ValidComponent } from "@solidjs/web"
import { cva, type VariantProps } from "class-variance-authority"
import { isStatic, omit } from "solid-js"

import { cn } from "~/lib/utils"

// Outrider edits to the generated part (HRW 2.4): it is the reference dashboard's
// chip, the chip radius (HRW 3.4), the mini step at medium weight (HRW 3.5),
// filled and never outlined. The variants are the five tones of HRW 6.3: ok,
// warn, bad and info are a 10% tint of their tone with the tone as text, the
// pair the token test holds to 4.5:1, and muted is the muted surface, plus
// neutral, the muted surface with the foreground as text, which weighs more
// than muted and spends no tone. The word
// carries the meaning and the tint is emphasis. The part draws no focus ring
// of its own (HRW 8.1) and has no transition, since nothing about it moves.

type PolymorphicProps<T extends ValidComponent, P> = Omit<P, "as" | "class" | "children"> &
  Omit<ComponentProps<T>, keyof P | "as" | "class" | "children" | "onChange"> & {
    as?: T
    class?: string | undefined
    children?: JSX.Element
  }

const badgeVariants = cva(
  "group/badge inline-flex h-5 w-fit shrink-0 items-center justify-center gap-1 rounded-chip px-1.5 py-0.5 text-mini font-medium whitespace-nowrap tabular-nums [&>svg]:size-3! [&_svg]:pointer-events-none",
  {
    variants: {
      variant: {
        ok: "bg-success/10 text-success",
        warn: "bg-warning/10 text-warning",
        bad: "bg-destructive/10 text-destructive",
        info: "bg-primary/10 text-primary",
        muted: "bg-muted text-muted-foreground",
        neutral: "bg-muted text-foreground",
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
