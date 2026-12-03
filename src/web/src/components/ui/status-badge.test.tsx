import { render, screen } from "@solidjs/testing-library"
import { expect, test } from "vitest"
import type { Severity } from "~/api/types"
import { ScanStatusBadge, SeverityBadge } from "./status-badge"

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

test("a running scan's chip is in the info tone, a thing in motion the owner started", () => {
  render(() => <ScanStatusBadge status="running" />)
  expect(screen.getByText("Running")).toHaveAttribute("data-variant", "info")
})
