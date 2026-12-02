import { LoaderCircle } from "@lucide/solid"
import { omit, Show } from "solid-js"
import {
  Button as PrimitiveButton,
  type ButtonProps as PrimitiveButtonProps,
} from "~/components/primitives/button"

export type ButtonProps = PrimitiveButtonProps & {
  /** Slow work is running: a spinner beside the label, aria-busy, and
   *  disabled until the work ends (HRW 6.2). */
  busy?: boolean
}

/** The primitives' Button with the application's busy state. */
export function Button(props: ButtonProps) {
  const rest = omit(props, "busy", "disabled", "children")
  return (
    <PrimitiveButton
      {...rest}
      disabled={props.busy === true || props.disabled === true}
      aria-busy={props.busy === true ? "true" : undefined}
    >
      <Show when={props.busy}>
        <LoaderCircle class="animate-spin" aria-hidden="true" />
      </Show>
      {props.children}
    </PrimitiveButton>
  )
}
