import { levelNames } from "~/api/scans"
import type { Level, RunState, ScanStatus, Severity } from "~/api/types"
import { Badge, type BadgeProps } from "~/components/primitives/badge"

type Tone = NonNullable<BadgeProps["variant"]>

// The one place a scan's status and level, a scanner run's state, a finding's
// severity and its marks map to a chip tone (HRW 6.3). Something in motion
// that the owner started is info, the primary's blue.
const scanStatuses: Record<ScanStatus, { label: string; tone: Tone }> = {
  queued: { label: "Queued", tone: "muted" },
  running: { label: "Running", tone: "info" },
  completed: { label: "Completed", tone: "ok" },
  failed: { label: "Failed", tone: "bad" },
  cancelled: { label: "Cancelled", tone: "muted" },
}

// A run that timed out is bad, not muted: the scanner stopped short of the
// site on its own, and the scan may miss what it would have found.
const runStates: Record<RunState, { label: string; tone: Tone }> = {
  pending: { label: "Pending", tone: "muted" },
  running: { label: "Running", tone: "info" },
  completed: { label: "Completed", tone: "ok" },
  failed: { label: "Failed", tone: "bad" },
  cancelled: { label: "Cancelled", tone: "muted" },
  timed_out: { label: "Timed out", tone: "bad" },
}

// The reference report's severity bands: critical convicts and is bad, high
// flags and is warn, and medium, low and info inform and are muted, so the
// word tells those three apart.
const severities: Record<Severity, { label: string; tone: Tone }> = {
  critical: { label: "Critical", tone: "bad" },
  high: { label: "High", tone: "warn" },
  medium: { label: "Medium", tone: "muted" },
  low: { label: "Low", tone: "muted" },
  info: { label: "Info", tone: "muted" },
}

/** What a finding's mark says about it: new since the earlier scan, found by
 *  a run that stopped early, or not compared because its scanner did not
 *  complete in one of the two scans. */
export type FindingMark = "new" | "partial" | "unknown"

// New is the neutral chip, stronger than the muted ones without spending a
// tone: amber is high severity's, and a new high finding carries both.
// Partial and unknown are facts about the comparison.
const marks: Record<FindingMark, { label: string; tone: Tone }> = {
  new: { label: "New", tone: "neutral" },
  partial: { label: "Partial", tone: "muted" },
  unknown: { label: "Unknown", tone: "muted" },
}

/** A scan's status as a chip in its tone. A completed scan that was blocked
 *  or could not reach the site is muted rather than ok, so with the Blocked
 *  chip beside it the scan never reads as plainly done. A blocked scan of
 *  any other status keeps its tone. */
export function ScanStatusBadge(props: { status: ScanStatus; blocked?: boolean }) {
  const tone = () =>
    props.blocked && props.status === "completed" ? "muted" : scanStatuses[props.status].tone
  return <Badge variant={tone()}>{scanStatuses[props.status].label}</Badge>
}

/** That a scan was blocked or could not reach the site, as a chip beside its
 *  status, which reads Completed, muted, for a scan blocked part of the way.
 *  Neutral, as New is: amber is high severity's, and the findings under the
 *  scans list carry severities. */
export function ScanBlockedBadge() {
  return <Badge variant="neutral">Blocked</Badge>
}

/** A scan's level as a chip. Both levels are facts, so both are muted. */
export function LevelBadge(props: { level: Level }) {
  return <Badge variant="muted">{levelNames[props.level]}</Badge>
}

/** A scanner run's state as a chip in its tone. A completed run of a scan
 *  that was blocked or could not reach the site is muted rather than ok, as
 *  the scan's own status is, so no run reads as a clean result. A run in any
 *  other state keeps its tone. */
export function RunStateBadge(props: { state: RunState; blocked?: boolean }) {
  const tone = () =>
    props.blocked && props.state === "completed" ? "muted" : runStates[props.state].tone
  return <Badge variant={tone()}>{runStates[props.state].label}</Badge>
}

/** A finding's severity as a chip in its tone, a fixed width so the titles
 *  beside a column of them line up. */
export function SeverityBadge(props: { severity: Severity }) {
  return (
    <Badge variant={severities[props.severity].tone} class="w-16">
      {severities[props.severity].label}
    </Badge>
  )
}

/** One of a finding's marks as a chip in its tone. */
export function FindingMarkBadge(props: { mark: FindingMark }) {
  return <Badge variant={marks[props.mark].tone}>{marks[props.mark].label}</Badge>
}
