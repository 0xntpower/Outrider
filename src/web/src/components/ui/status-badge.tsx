import type { ScanStatus } from "~/api/types"
import { Badge, type BadgeProps } from "~/components/primitives/badge"

type Tone = NonNullable<BadgeProps["variant"]>

// The one place a scan's status maps to a badge tone (HRW 6.3).
const scanStatuses: Record<ScanStatus, { label: string; tone: Tone }> = {
  queued: { label: "Queued", tone: "muted" },
  running: { label: "Running", tone: "warn" },
  completed: { label: "Completed", tone: "ok" },
  failed: { label: "Failed", tone: "bad" },
  cancelled: { label: "Cancelled", tone: "muted" },
}

/** A scan's status as a badge in its tone. */
export function ScanStatusBadge(props: { status: ScanStatus }) {
  return <Badge variant={scanStatuses[props.status].tone}>{scanStatuses[props.status].label}</Badge>
}
