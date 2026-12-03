import { type ComponentProps, dynamic, type ValidComponent } from "@solidjs/web"
import { cva, type VariantProps } from "class-variance-authority"
import { isStatic, omit } from "solid-js"

import { cn } from "~/lib/utils"

// Outrider edits to the generated part (HRW 2.4): the variants are the reference
// dashboard's buttons, default (its primary), secondary, ghost and
// destructive (its danger), so link, outline, xs, lg, icon-xs and icon-lg
// are gone (HRW 6.1). Every text variant shares one box, px-4 py-2 in the
// 14px step at the lg radius, so buttons placed side by side line up, sm is
// the one size modifier, and icon and icon-sm are its 36 and 28 px squares.
// Under a coarse pointer every size grows to 44 px. A disabled default takes
// the muted fill and the others dim. Focus is the one global outline (HRW
// 8.1), so the part's own focus ring and outline-none are gone, there is no
// press transform (HRW 9.1), the transition names its properties (HRW 9.2),
// and text sizes are the type steps (HRW 3.5). buttonVariants merges its
// classes with cn, since a link styled as a button takes them as they come:
// unmerged, the base's border-transparent and destructive's border share a
// property, stylesheet order picks transparent, and the edge is lost.
const variants = cva(
  "group/button inline-flex shrink-0 items-center justify-center gap-2 rounded-lg border border-transparent bg-clip-padding px-4 py-2 text-prose leading-5 font-medium whitespace-nowrap transition-colors select-none pointer-coarse:min-h-11 pointer-coarse:min-w-11 disabled:pointer-events-none aria-invalid:border-destructive [&_svg]:pointer-events-none [&_svg]:shrink-0 [&_svg:not([class*='size-'])]:size-4",
  {
    variants: {
      variant: {
        default:
          "bg-primary text-primary-foreground hover:bg-primary/90 disabled:bg-muted disabled:text-muted-foreground",
        secondary:
          "bg-secondary text-foreground hover:bg-secondary/80 disabled:opacity-50 aria-expanded:bg-secondary/80",
        ghost:
          "text-secondary-foreground hover:bg-muted/70 hover:text-foreground disabled:opacity-50 aria-expanded:bg-muted/70",
        destructive:
          "border-destructive/40 bg-destructive/10 text-destructive hover:bg-destructive/15 disabled:opacity-50",
      },
      size: {
        default: "",
        sm: "gap-1.5 rounded-md px-2.5 py-1.5 text-data leading-4 [&_svg:not([class*='size-'])]:size-3.5",
        icon: "size-9 rounded-md p-0",
        "icon-sm": "size-7 rounded-md p-0",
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
