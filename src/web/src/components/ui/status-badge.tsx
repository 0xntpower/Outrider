import type { RunState, ScanStatus, Severity } from "~/api/types"
import { Badge, type BadgeProps } from "~/components/primitives/badge"

type Tone = NonNullable<BadgeProps["variant"]>

// The one place a scan's status, a scanner run's state, a finding's severity
// and its marks map to a badge tone (HRW 6.3).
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

// Four tones for five severities: critical and high are both bad, and low and
// info both muted, so the label tells each pair apart.
const severities: Record<Severity, { label: string; tone: Tone }> = {
  critical: { label: "Critical", tone: "bad" },
  high: { label: "High", tone: "bad" },
  medium: { label: "Medium", tone: "warn" },
  low: { label: "Low", tone: "muted" },
  info: { label: "Info", tone: "muted" },
}

/** What a finding's mark says about it: new since the earlier scan, found by
 *  a run that stopped early, or not compared because its scanner did not
 *  complete in one of the two scans. */
export type FindingMark = "new" | "partial" | "unknown"

const marks: Record<FindingMark, { label: string; tone: Tone }> = {
  new: { label: "New", tone: "warn" },
  partial: { label: "Partial", tone: "muted" },
  unknown: { label: "Unknown", tone: "muted" },
}

/** A scan's status as a badge in its tone. */
export function ScanStatusBadge(props: { status: ScanStatus }) {
  return <Badge variant={scanStatuses[props.status].tone}>{scanStatuses[props.status].label}</Badge>
}

/** A scanner run's state as a badge in its tone. */
export function RunStateBadge(props: { state: RunState }) {
  return <Badge variant={runStates[props.state].tone}>{runStates[props.state].label}</Badge>
}

/** A finding's severity as a badge in its tone, a fixed width so the titles
 *  beside a column of them line up. */
export function SeverityBadge(props: { severity: Severity }) {
  return (
    <Badge variant={severities[props.severity].tone} class="w-16">
      {severities[props.severity].label}
    </Badge>
  )
}

/** One of a finding's marks as a badge in its tone. */
export function FindingMarkBadge(props: { mark: FindingMark }) {
  return <Badge variant={marks[props.mark].tone}>{marks[props.mark].label}</Badge>
}
