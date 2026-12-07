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

// A blocked scan's mark sits on the site page above findings that carry
// severities, so it spends no tone either.
test("a blocked scan's mark is the neutral chip, never a tone", () => {
  render(() => <ScanBlockedBadge />)
  expect(screen.getByText("Blocked")).toHaveAttribute("data-variant", "neutral")
})
