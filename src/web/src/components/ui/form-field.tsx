import type { JSX } from "@solidjs/web"
import { createUniqueId, Show } from "solid-js"
import { Field, FieldDescription, FieldError, FieldLabel } from "~/components/primitives/field"

/** The attributes FormField hands its control. */
export type ControlProps = {
  id: string
  "aria-describedby": string | undefined
  "aria-invalid": "true" | undefined
}

export type FormFieldProps = {
  label: string
  /** Help text under the control. */
  help?: string
  /** What is wrong with the value, one message each. */
  errors?: readonly string[]
  /** Renders the control, spreading control onto it. */
  children: (control: ControlProps) => JSX.Element
}

/** A labelled control with its help text and errors, tied to it by id and
 *  aria-describedby, the errors first, and marked invalid while it has
 *  errors (HRW 6.4). */
export function FormField(props: FormFieldProps) {
  const id = createUniqueId()
  const helpId = `${id}-help`
  const errorId = `${id}-error`
  const invalid = () => (props.errors?.length ?? 0) > 0
  const control: ControlProps = {
    id,
    get "aria-describedby"() {
      const ids = [invalid() ? errorId : "", props.help === undefined ? "" : helpId]
      return ids.filter((x) => x !== "").join(" ") || undefined
    },
    get "aria-invalid"() {
      return invalid() ? "true" : undefined
    },
  }
  return (
    <Field>
      <FieldLabel for={id}>{props.label}</FieldLabel>
      {props.children(control)}
      <Show when={invalid()}>
        <FieldError
          id={errorId}
          class="wrap-break-word first-letter:uppercase"
          errors={props.errors?.map((message) => ({ message }))}
        />
      </Show>
      <Show when={props.help}>
        {(help) => <FieldDescription id={helpId}>{help()}</FieldDescription>}
      </Show>
    </Field>
  )
}
