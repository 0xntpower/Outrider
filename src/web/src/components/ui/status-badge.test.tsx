import { render, screen } from "@solidjs/testing-library"
import { expect, test } from "vitest"
import type { RunState, ScanStatus, Severity } from "~/api/types"
import {
  FindingMarkBadge,
  RunStateBadge,
  ScanBlockedBadge,
  ScanStatusBadge,
  SeverityBadge,
} from "./status-badge"

// The reference report's severity bands: critical convicts, high flags, and the
// rest inform, so critical and high never share a tone (HRW 6.3).
test.each<[Severity, string, string]>([
  ["critical", "Critical", "bad"],
  ["high", "High", "warn"],
  ["medium", "Medium", "muted"],
  ["low", "Low", "muted"],
  ["info", "Info", "muted"],
])("a %s finding's chip says %s in the %s tone", (severity, label, tone) => {
  render(() => <SeverityBadge severity={severity} />)
  expect(screen.getByText(label)).toHaveAttribute("data-variant", tone)
})

// Amber is the severity axis's second band, so New, which a high finding may
// carry beside its High chip, takes the neutral chip and spends no tone.
test("a new finding's mark is the neutral chip, never a tone", () => {
  render(() => <FindingMarkBadge mark="new" />)
  expect(screen.getByText("New")).toHaveAttribute("data-variant", "neutral")
})

test("a running scan's chip is in the info tone, a thing in motion the owner started", () => {
  render(() => <ScanStatusBadge status="running" />)
  expect(screen.getByText("Running")).toHaveAttribute("data-variant", "info")
})

// A blocked scan's mark sits on the site page above findings that carry
// severities, so it spends no tone either (HRW 6.3).
test("a blocked scan's mark is the neutral chip, never a tone", () => {
  render(() => <ScanBlockedBadge />)
  expect(screen.getByText("Blocked")).toHaveAttribute("data-variant", "neutral")
})

// Completed in the ok tone beside Blocked would read as plainly done, so a
// blocked completed scan's status is muted. A blocked scan of another status
// keeps its tone, and a completed scan that was not blocked keeps ok.
test.each<[ScanStatus, boolean, string]>([
  ["completed", true, "muted"],
  ["completed", false, "ok"],
  ["failed", true, "bad"],
  ["running", true, "info"],
])("a %s scan's chip, blocked %s, is in the %s tone", (status, blocked, tone) => {
  render(() => <ScanStatusBadge status={status} blocked={blocked} />)
  expect(screen.getByText(/^(Completed|Failed|Running)$/)).toHaveAttribute("data-variant", tone)
})

// A run of a blocked scan that completed is muted as the scan's own status
// is, so no green chip in the Scanners table reads as a clean result. A run
// that failed, timed out or still runs keeps its tone.
test.each<[RunState, boolean, string, string]>([
  ["completed", true, "Completed", "muted"],
  ["completed", false, "Completed", "ok"],
  ["failed", true, "Failed", "bad"],
  ["timed_out", true, "Timed out", "bad"],
  ["running", true, "Running", "info"],
])("a %s run's chip, blocked %s, says %s in the %s tone", (state, blocked, label, tone) => {
  render(() => <RunStateBadge state={state} blocked={blocked} />)
  expect(screen.getByText(label)).toHaveAttribute("data-variant", tone)
})
