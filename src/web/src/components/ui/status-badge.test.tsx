import { render, screen } from "@solidjs/testing-library"
import { expect, test } from "vitest"
import type { Severity } from "~/api/types"
import { FindingMarkBadge, ScanBlockedBadge, ScanStatusBadge, SeverityBadge } from "./status-badge"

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

// A blocked scan's mark sits beside its status, which reads Completed in the
// ok tone, so it takes the blocked alert's warn tone to outweigh it.
test("a blocked scan's mark is the warn chip", () => {
  render(() => <ScanBlockedBadge />)
  expect(screen.getByText("Blocked")).toHaveAttribute("data-variant", "warn")
})
