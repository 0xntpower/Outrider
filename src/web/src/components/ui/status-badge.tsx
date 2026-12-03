import type { RunState, ScanStatus } from "~/api/types"
import { Badge, type BadgeProps } from "~/components/primitives/badge"

type Tone = NonNullable<BadgeProps["variant"]>

// The one place a scan's status and a scanner run's state map to a badge
// tone (HRW 6.3).
const scanStatuses: Record<ScanStatus, { label: string; tone: Tone }> = {
  queued: { label: "Queued", tone: "muted" },
  running: { label: "Running", tone: "warn" },
  completed: { label: "Completed", tone: "ok" },
  failed: { label: "Failed", tone: "bad" },
  cancelled: { label: "Cancelled", tone: "muted" },
}

// A run that timed out is bad, not muted: the scanner stopped short of the
// site on its own, and the scan may miss what it would have found.
const runStates: Record<RunState, { label: string; tone: Tone }> = {
  pending: { label: "Pending", tone: "muted" },
  running: { label: "Running", tone: "warn" },
  completed: { label: "Completed", tone: "ok" },
  failed: { label: "Failed", tone: "bad" },
  cancelled: { label: "Cancelled", tone: "muted" },
  timed_out: { label: "Timed out", tone: "bad" },
}

/** A scan's status as a badge in its tone. */
export function ScanStatusBadge(props: { status: ScanStatus }) {
  return <Badge variant={scanStatuses[props.status].tone}>{scanStatuses[props.status].label}</Badge>
}

/** A scanner run's state as a badge in its tone. */
export function RunStateBadge(props: { state: RunState }) {
  return <Badge variant={runStates[props.state].tone}>{runStates[props.state].label}</Badge>
}
