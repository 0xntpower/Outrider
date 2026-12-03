import { type ComponentProps, dynamic, type ValidComponent } from "@solidjs/web"
import { cva, type VariantProps } from "class-variance-authority"
import { isStatic, omit } from "solid-js"

import { cn } from "~/lib/utils"

// Outrider edits to the generated part (HRW 2.4): exactly the variants
// default, secondary, ghost, destructive and outline and the sizes sm,
// default, icon and icon-sm (HRW 6.1), so link, xs, lg, icon-xs and
// icon-lg are gone. Focus is the one global outline (HRW 8.1), so the
// part's own focus ring and outline-none are gone. The transition names
// its properties (HRW 9.2), radii are on the ladder (HRW 3.4), text
// sizes are the type steps (HRW 3.5), and secondary's hover is an
// opacity step, since its color-mix read --secondary as a colour where
// the tokens hold HSL components (HRW 3.1). buttonVariants merges its
// classes with cn, since a link styled as a button takes them as they come:
// unmerged, the base's border-transparent and outline's border-border share
// a property, stylesheet order picks transparent, and the outline loses its
// border.
const variants = cva(
  "group/button rounded-lg border border-transparent bg-clip-padding text-data font-medium active:not-aria-[haspopup]:translate-y-px aria-invalid:border-destructive aria-invalid:ring-3 aria-invalid:ring-destructive/20 dark:aria-invalid:border-destructive/50 dark:aria-invalid:ring-destructive/40 [&_svg:not([class*='size-'])]:size-4 inline-flex shrink-0 items-center justify-center whitespace-nowrap transition-colors select-none disabled:pointer-events-none disabled:opacity-50 [&_svg]:pointer-events-none [&_svg]:shrink-0",
  {
    variants: {
      variant: {
        default: "bg-primary text-primary-foreground hover:bg-primary/80",
        outline:
          "border-border bg-background hover:bg-muted hover:text-foreground aria-expanded:bg-muted aria-expanded:text-foreground dark:border-input dark:bg-input/30 dark:hover:bg-input/50",
        secondary:
          "bg-secondary text-secondary-foreground hover:bg-secondary/80 aria-expanded:bg-secondary aria-expanded:text-secondary-foreground",
        ghost:
          "hover:bg-muted hover:text-foreground aria-expanded:bg-muted aria-expanded:text-foreground dark:hover:bg-muted/50",
        destructive:
          "bg-destructive/10 text-destructive hover:bg-destructive/20 dark:bg-destructive/20 dark:hover:bg-destructive/30",
      },
      size: {
        default:
          "h-8 gap-1.5 px-2.5 has-data-[icon=inline-end]:pr-2 has-data-[icon=inline-start]:pl-2",
        sm: "h-7 gap-1 rounded-md px-2.5 text-mini in-data-[slot=button-group]:rounded-lg has-data-[icon=inline-end]:pr-1.5 has-data-[icon=inline-start]:pl-1.5 [&_svg:not([class*='size-'])]:size-3.5",
        icon: "size-8",
        "icon-sm": "size-7 rounded-md in-data-[slot=button-group]:rounded-lg",
      },
    },
    defaultVariants: {
      variant: "default",
      size: "default",
    },
  },
)
const buttonVariants = (props?: VariantProps<typeof variants>) => cn(variants(props))
type ButtonProps<T extends ValidComponent = "button"> = Omit<
  ComponentProps<NoInfer<T>>,
  "as" | "class" | "variant" | "size"
> &
  VariantProps<typeof buttonVariants> & {
    as?: T
    class?: string
  }

function Button<T extends ValidComponent = "button">(props: ButtonProps<T>) {
  const Comp = dynamic<ValidComponent>(() => props.as ?? "button", {
    static: isStatic(props, "as"),
  })
  const rest = omit(props, "as", "class", "variant", "size")
  return (
    <Comp
      type={(props.as ?? "button") === "button" ? "button" : undefined}
      data-slot="button"
      data-variant={props.variant === undefined ? "default" : props.variant}
      data-size={props.size === undefined ? "default" : props.size}
      class={cn(buttonVariants({ variant: props.variant, size: props.size }), props.class)}
      {...rest}
    />
  )
}

export { Button, type ButtonProps, buttonVariants }
