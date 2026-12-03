const dateOnly = new Intl.DateTimeFormat(undefined, { dateStyle: "medium" })
const dateAndTime = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" })

/** An API time, an RFC 3339 text, in the reader's locale and time zone: the
 *  date, and the time of day too with withTime. */
export function Time(props: { value: string; withTime?: boolean }) {
  return (
    <time datetime={props.value}>
      {(props.withTime === true ? dateAndTime : dateOnly).format(new Date(props.value))}
    </time>
  )
}
