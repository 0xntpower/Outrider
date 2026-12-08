import { render, screen, waitFor, within } from "@solidjs/testing-library"
import userEvent from "@testing-library/user-event"
import { expect, test, vi } from "vitest"
import { App } from "~/App"
import { type Handler, json, noContent, pending, stubApi } from "~/test/api"
import { expectTrail, trail } from "~/test/trail"

const example = {
  id: 1,
  name: "Example",
  urls: ["https://example.com/", "https://www.example.com/login"],
  hosts: ["example.com", "www.example.com"],
  created_at: "2026-12-01T10:00:00Z",
}

const running = {
  id: 9,
  site_id: 1,
  level: "attack",
  route: "direct",
  has_session: true,
  urls: example.urls,
  hosts: example.hosts,
  status: "running",
  blocked_warning: false,
  blocked_reason: "",
  queued_at: "2026-12-02T09:00:00Z",
  started_at: "2026-12-02T09:00:05Z",
  runs: [{ scanner: "zap", state: "running", phase: "spidering" }],
}

const completed = {
  ...running,
  id: 8,
  level: "safe",
  has_session: false,
  status: "completed",
  queued_at: "2026-12-01T09:00:00Z",
  finished_at: "2026-12-01T09:30:00Z",
  runs: [{ scanner: "zap", state: "completed" }],
}

const noFindings = {
  has_baseline: false,
  findings: [],
  fixed: [],
  dismissed_count: 0,
  coverage_warning: false,
}

// The site page's latest completed scan as its own page reads it, and every
// scan's findings.
const scanRoutes = {
  "GET /api/v1/scans/8": json({
    ...completed,
    refusals: [],
    other_hosts: [],
    third_party: [],
    coverage_warning: false,
    certificate_changed: false,
    exits: [],
  }),
  "GET /api/v1/scans/8/findings": json(noFindings),
  "GET /api/v1/scans/9/findings": json(noFindings),
}

function openSite(routes: Record<string, Handler>) {
  const requests = stubApi({
    "GET /api/v1/sites/1": json(example),
    "GET /api/v1/sites/1/scans": json([running, completed]),
    ...scanRoutes,
    ...routes,
  })
  history.pushState(null, "", "/sites/1")
  render(() => <App />)
  return requests
}

test("the site page shows the site and its scans with their status", async () => {
  openSite({})
  expect(await screen.findByRole("heading", { level: 1, name: "Example" })).toBeInTheDocument()
  expect(screen.getByText("https://www.example.com/login")).toBeInTheDocument()
  const attack = await screen.findByRole("row", { name: /Attack/ })
  expect(within(attack).getByText("Running")).toBeInTheDocument()
  expect(within(attack).getByRole("link")).toHaveAttribute("href", "/scans/9")
  const safe = screen.getByRole("row", { name: /Safe/ })
  expect(within(safe).getByText("Completed")).toBeInTheDocument()
  expect(within(safe).getByRole("link")).toHaveAttribute("href", "/scans/8")
  expect(screen.getByRole("link", { name: "Edit site" })).toHaveAttribute("href", "/sites/1/edit")
  expect(screen.getByRole("link", { name: "Start a scan" })).toHaveAttribute(
    "href",
    "/sites/1/scans/new",
  )
})

test("the site page says when the site has no scans", async () => {
  openSite({ "GET /api/v1/sites/1/scans": json([]) })
  expect(
    await screen.findByText("No scans of this site yet. Start a scan to check it."),
  ).toBeInTheDocument()
})

test("the scans poll every 5 s while one is queued or running, and stop when none is", async () => {
  vi.useFakeTimers({ shouldAdvanceTime: true })
  let scans: Handler = json([running, completed])
  const requests = stubApi({
    "GET /api/v1/sites/1": json(example),
    "GET /api/v1/sites/1/scans": (init) => scans(init),
    ...scanRoutes,
  })
  history.pushState(null, "", "/sites/1")
  render(() => <App />)
  await screen.findByRole("row", { name: /Attack/ })
  const reads = () => requests.filter((r) => r.path === "/api/v1/sites/1/scans").length
  expect(reads()).toBe(1)
  await vi.advanceTimersByTimeAsync(4000)
  expect(reads()).toBe(1)
  await vi.advanceTimersByTimeAsync(1100)
  expect(reads()).toBe(2)
  scans = json([{ ...running, status: "completed" }, completed])
  await vi.advanceTimersByTimeAsync(5000)
  expect(reads()).toBe(3)
  await waitFor(() =>
    expect(
      within(screen.getByRole("row", { name: /Attack/ })).getByText("Completed"),
    ).toBeInTheDocument(),
  )
  await vi.advanceTimersByTimeAsync(30_000)
  expect(reads()).toBe(3)
})

test("the site page shows a skeleton while its scans load", async () => {
  openSite({ "GET /api/v1/sites/1/scans": pending })
  const skeleton = await screen.findByRole("status", { name: "Loading scans" })
  // Sheet rows, as the loaded scans are, not a card.
  expect(skeleton.closest('[data-slot="card"]')).toBeNull()
})

test("a poll of the scans that fails says so above the scans it last loaded", async () => {
  vi.useFakeTimers({ shouldAdvanceTime: true })
  let scans: Handler = json([running, completed])
  stubApi({
    "GET /api/v1/sites/1": json(example),
    "GET /api/v1/sites/1/scans": (init) => scans(init),
    ...scanRoutes,
  })
  history.pushState(null, "", "/sites/1")
  render(() => <App />)
  const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime })
  await screen.findByRole("row", { name: /Attack/ })
  scans = json({ error: "internal error", fields: {} }, 500)
  // The poll, then the query's three retries.
  await vi.advanceTimersByTimeAsync(5000 + 8000)
  expect(await screen.findByText("Scans could not be refreshed")).toBeInTheDocument()
  expect(
    screen.getByText("Outrider failed on this request. Check its log for the cause, then retry."),
  ).toBeInTheDocument()
  expect(screen.getByRole("row", { name: /Attack/ })).toBeInTheDocument()
  scans = json([completed])
  await user.click(screen.getByRole("button", { name: "Retry" }))
  await waitFor(() =>
    expect(screen.queryByText("Scans could not be refreshed")).not.toBeInTheDocument(),
  )
  expect(screen.queryByRole("row", { name: /Attack/ })).not.toBeInTheDocument()
})

test("the top bar's trail leads from Sites to the site", async () => {
  openSite({})
  await expectTrail([["Sites", "/"]], "Example")
})

test("a site that does not exist says so, and the trail leads back to the sites", async () => {
  openSite({ "GET /api/v1/sites/1": json({ error: "no such site", fields: {} }, 404) })
  const alert = await screen.findByRole("alert")
  expect(within(alert).getByText("Site could not be loaded")).toBeInTheDocument()
  expect(within(alert).getByText("no such site")).toBeInTheDocument()
  expect(within(trail()).getByRole("link", { name: "Sites" })).toHaveAttribute("href", "/")
})

test("a site with no scans says so on the sheet the scans would take, not on a card", async () => {
  openSite({ "GET /api/v1/sites/1/scans": json([]) })
  const scans = await screen.findByRole("region", { name: "Scans" })
  const empty = await within(scans).findByText(
    "No scans of this site yet. Start a scan to check it.",
  )
  expect(empty.closest('[data-slot="card"]')).toBeNull()
})

test("a failed refetch keeps the site, its scans and an open delete dialog", async () => {
  vi.useFakeTimers({ shouldAdvanceTime: true })
  let site: Handler = json(example)
  let scans: Handler = json([running, completed])
  stubApi({
    "GET /api/v1/sites/1": (init) => site(init),
    "GET /api/v1/sites/1/scans": (init) => scans(init),
    ...scanRoutes,
  })
  history.pushState(null, "", "/sites/1")
  render(() => <App />)
  const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime })
  await screen.findByRole("row", { name: /Attack/ })
  await user.click(screen.getByRole("button", { name: "Delete site" }))
  await screen.findByRole("alertdialog", { name: "Delete Example?" })
  site = json({ error: "internal error", fields: {} }, 500)
  scans = site
  // The owner comes back to the tab, which refetches the stale site and scans.
  window.dispatchEvent(new Event("visibilitychange"))
  await vi.advanceTimersByTimeAsync(10_000)
  expect(screen.getByRole("alertdialog", { name: "Delete Example?" })).toBeInTheDocument()
  expect(
    screen.getByRole("heading", { level: 1, name: "Example", hidden: true }),
  ).toBeInTheDocument()
  expect(screen.getByRole("row", { name: /Attack/, hidden: true })).toBeInTheDocument()
  expect(screen.queryByText("Site could not be loaded")).not.toBeInTheDocument()
  expect(screen.queryByText("Scans could not be loaded")).not.toBeInTheDocument()
})

test("deleting a site asks first, and Cancel keeps it", async () => {
  const requests = openSite({})
  const user = userEvent.setup()
  const trigger = await screen.findByRole("button", { name: "Delete site" })
  await user.click(trigger)
  const dialog = await screen.findByRole("alertdialog", { name: "Delete Example?" })
  const cancel = within(dialog).getByRole("button", { name: "Cancel" })
  await waitFor(() => expect(cancel).toHaveFocus())
  await user.click(cancel)
  await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument())
  expect(trigger).toHaveFocus()
  expect(requests.filter((r) => r.method === "DELETE")).toEqual([])
})

test("Escape closes the delete confirmation and gives focus back", async () => {
  openSite({})
  const user = userEvent.setup()
  const trigger = await screen.findByRole("button", { name: "Delete site" })
  await user.click(trigger)
  await screen.findByRole("alertdialog", { name: "Delete Example?" })
  await user.keyboard("{Escape}")
  await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument())
  expect(trigger).toHaveFocus()
})

test("deleting a site goes back to the sites list", async () => {
  const requests = openSite({
    "DELETE /api/v1/sites/1": noContent,
    "GET /api/v1/sites": json([]),
  })
  const user = userEvent.setup()
  await user.click(await screen.findByRole("button", { name: "Delete site" }))
  const dialog = await screen.findByRole("alertdialog", { name: "Delete Example?" })
  await user.click(within(dialog).getByRole("button", { name: "Delete site" }))
  expect(await screen.findByRole("heading", { level: 1, name: "Sites" })).toBeInTheDocument()
  expect(location.pathname).toBe("/")
  expect(requests.filter((r) => r.method === "DELETE").map((r) => r.path)).toEqual([
    "/api/v1/sites/1",
  ])
})

// The rail shows the sites list on every page, and a delete reads it again.
// The sites list opens on the delete's answer, not on that read's, and
// without the deleted site.
test("deleting a site goes back to the sites list while the rail's list is being read again", async () => {
  let answerList: (list: unknown[]) => void = () => undefined
  let sites: Handler = json([example])
  openSite({ "DELETE /api/v1/sites/1": noContent, "GET /api/v1/sites": (init) => sites(init) })
  await within(screen.getByRole("navigation", { name: "Main" })).findByRole("link", {
    name: "Example",
  })
  sites = () =>
    new Promise<Response>((resolve) => {
      answerList = (list) => resolve(Response.json(list))
    })
  const user = userEvent.setup()
  await user.click(await screen.findByRole("button", { name: "Delete site" }))
  const dialog = await screen.findByRole("alertdialog", { name: "Delete Example?" })
  await user.click(within(dialog).getByRole("button", { name: "Delete site" }))
  expect(await screen.findByRole("heading", { level: 1, name: "Sites" })).toBeInTheDocument()
  expect(location.pathname).toBe("/")
  expect(screen.getByText("No sites saved. Add a site to scan it.")).toBeInTheDocument()
  expect(screen.queryByRole("link", { name: "Example" })).not.toBeInTheDocument()
  answerList([])
  expect(await screen.findByText("No sites saved. Add a site to scan it.")).toBeInTheDocument()
})

test("a site with a scan queued or running is kept, and the dialog says why", async () => {
  openSite({
    "DELETE /api/v1/sites/1": json(
      {
        error:
          "Cancel this site's queued and running scans and wait for them to end before deleting the site.",
        fields: {},
      },
      409,
    ),
  })
  const user = userEvent.setup()
  await user.click(await screen.findByRole("button", { name: "Delete site" }))
  const dialog = await screen.findByRole("alertdialog", { name: "Delete Example?" })
  await user.click(within(dialog).getByRole("button", { name: "Delete site" }))
  expect(
    await within(dialog).findByText(
      "Cancel this site's queued and running scans and wait for them to end before deleting the site.",
    ),
  ).toBeInTheDocument()
  expect(screen.getByRole("alertdialog", { name: "Delete Example?" })).toBeInTheDocument()
  expect(location.pathname).toBe("/sites/1")
})

test("the site page shows the findings of its latest completed scan", async () => {
  const requests = openSite({
    "GET /api/v1/scans/8/findings": json({
      has_baseline: false,
      findings: [
        {
          id: 50,
          fingerprint: "f".repeat(64),
          scanner: "nuclei",
          rule_id: "git-config",
          host: "example.com",
          title: "Exposed Git configuration",
          severity: "critical",
          locations: [{ url: "https://example.com/.git/config" }],
          location_count: 1,
          new: false,
          unknown: false,
          dismissed: false,
          dismissal_reason: "",
        },
      ],
      fixed: [],
      dismissed_count: 0,
      coverage_warning: false,
    }),
  })
  const section = await screen.findByRole("region", { name: "Findings" })
  expect(
    await within(section).findByRole("button", { name: /Exposed Git configuration/ }),
  ).toBeInTheDocument()
  // One line: the scan the findings are from, its level, its date linked,
  // and the lack of an earlier scan to compare with.
  const from = within(section).getByText(/^From the Safe scan of /)
  expect(from.querySelector('time[datetime="2026-12-01T09:00:00Z"]')?.closest("a")).toHaveAttribute(
    "href",
    "/scans/8",
  )
  expect(from).toHaveTextContent(/^From the Safe scan of .+\. No earlier scan to compare with\.$/)
  // Every run completed and egress refused nothing, so nothing is missing.
  await waitFor(() => expect(requests.map((r) => r.path)).toContain("/api/v1/scans/8"))
  expect(within(section).queryByText("Findings may be missing")).not.toBeInTheDocument()
  // The running scan, newer, has no findings read for the site page.
  expect(requests.map((r) => r.path)).not.toContain("/api/v1/scans/9/findings")
})

// A completed scan may have runs that failed or timed out, and coverage cut
// short. Its empty list must not read as a clean site.
test("the site page says what its latest completed scan may have missed", async () => {
  const partly = {
    ...completed,
    runs: [
      { scanner: "nuclei", state: "completed" },
      {
        scanner: "testssl",
        state: "failed",
        error: "testssl.sh left no results for example.com:443",
      },
      { scanner: "zap", state: "timed_out" },
    ],
  }
  // The scan's own page is read late, so the notice waits for it.
  let answerView: () => void = () => undefined
  openSite({
    "GET /api/v1/sites/1/scans": json([partly]),
    "GET /api/v1/scans/8": () =>
      new Promise<Response>((resolve) => {
        answerView = () =>
          resolve(
            Response.json({
              ...partly,
              refusals: [{ host: "example.com", port: 443, reason: "unreachable" }],
              other_hosts: [],
              third_party: [],
              coverage_warning: true,
              certificate_changed: false,
              exits: [],
            }),
          )
      }),
  })
  const section = await screen.findByRole("region", { name: "Findings" })
  expect(await within(section).findByText("No findings in this scan.")).toBeInTheDocument()
  // An alert is read out when it appears and again when its text changes,
  // so it appears once, with all of its text.
  expect(within(section).queryByText("Findings may be missing")).not.toBeInTheDocument()
  answerView()
  const notice = (await within(section).findByText("Findings may be missing")).closest<HTMLElement>(
    "[role=alert]",
  )
  if (notice === null) throw new Error("the notice is not an alert")
  // One or two plain sentences: what happened, then where to look.
  expect(notice).toHaveTextContent(
    "In this scan, testssl failed, zap timed out, and Outrider refused or could not reach some destinations. Open the scan to see why.",
  )
  expect(within(notice).getByRole("link", { name: "Open the scan" })).toHaveAttribute(
    "href",
    "/scans/8",
  )
  expect(within(section).getByText(/^From the Safe scan of /)).toBeInTheDocument()
})

// The scan's own view says whether its coverage was cut and whether its
// certificate changed, so a failed read names both.
test("the site page says when its latest completed scan's coverage cannot be read", async () => {
  // A 4xx, which the query does not retry.
  openSite({ "GET /api/v1/scans/8": json({ error: "no such scan", fields: {} }, 404) })
  const section = await screen.findByRole("region", { name: "Findings" })
  const failed = await within(section).findByText(
    "Coverage and certificate of this scan could not be loaded",
  )
  expect(failed.closest("[role=alert]")).toHaveTextContent("no such scan")
})

test("lists each scan's route", async () => {
  openSite({ "GET /api/v1/sites/1/scans": json([running, { ...completed, route: "tor" }]) })
  await screen.findByRole("row", { name: /Attack/ })
  expect(screen.getByRole("columnheader", { name: "Route" })).toBeInTheDocument()
  expect(
    within(screen.getByRole("row", { name: /Attack/ })).getByText("Direct"),
  ).toBeInTheDocument()
  expect(
    within(screen.getByRole("row", { name: /Safe/ })).getByText("Through Tor"),
  ).toBeInTheDocument()
})

const blockedReason =
  "Blocked through Tor at the end: https://example.com/. zap met a challenge or a wall status in 74% of its 1200 answers."

const blocked = {
  ...completed,
  route: "tor",
  blocked_warning: true,
  blocked_reason: blockedReason,
}

const blockedView = {
  ...blocked,
  refusals: [],
  other_hosts: [],
  third_party: [],
  coverage_warning: false,
  certificate_changed: false,
  exits: [],
}

// Its status reads Completed, so a mark beside it says it was blocked or
// could not reach the site, and Completed is muted, not the ok tone.
test("marks a blocked scan in the scans list", async () => {
  openSite({
    "GET /api/v1/sites/1/scans": json([running, blocked]),
    "GET /api/v1/scans/8": json(blockedView),
  })
  const row = await screen.findByRole("row", { name: /Safe/ })
  expect(within(row).getByText("Completed")).toHaveAttribute("data-variant", "muted")
  expect(within(row).getByText("Blocked")).toHaveAttribute("data-slot", "badge")
  expect(within(row).getByText("Blocked")).toHaveAttribute("data-variant", "neutral")
  expect(
    within(screen.getByRole("row", { name: /Attack/ })).queryByText("Blocked"),
  ).not.toBeInTheDocument()
})

test("names a blocked latest scan among what it may have missed", async () => {
  openSite({
    "GET /api/v1/sites/1/scans": json([blocked]),
    "GET /api/v1/scans/8": json(blockedView),
  })
  const section = await screen.findByRole("region", { name: "Findings" })
  const notice = (await within(section).findByText("Findings may be missing")).closest<HTMLElement>(
    "[role=alert]",
  )
  if (notice === null) throw new Error("the notice is not an alert")
  expect(notice).toHaveTextContent(
    "In this scan, requests were blocked or could not reach the site. Open the scan to see why.",
  )
  // Its empty list does not read as a clean site either.
  expect(
    await within(section).findByText(
      "No findings, but this scan was blocked or could not reach the site, so this is not a clean result.",
    ),
  ).toBeInTheDocument()
  expect(within(section).queryByText("No findings in this scan.")).not.toBeInTheDocument()
})

test("names a blocked latest scan with the runs that did not complete", async () => {
  const partly = { ...blocked, runs: [{ scanner: "zap", state: "timed_out" }] }
  openSite({
    "GET /api/v1/sites/1/scans": json([partly]),
    "GET /api/v1/scans/8": json({ ...blockedView, ...partly }),
  })
  const section = await screen.findByRole("region", { name: "Findings" })
  const notice = (await within(section).findByText("Findings may be missing")).closest(
    "[role=alert]",
  )
  expect(notice).toHaveTextContent(
    "In this scan, zap timed out and requests were blocked or could not reach the site. Open the scan to see why.",
  )
})

test("flags a changed certificate on the latest scan", async () => {
  openSite({
    "GET /api/v1/scans/8": json({
      ...completed,
      refusals: [],
      other_hosts: [],
      third_party: [],
      coverage_warning: false,
      certificate_changed: true,
      exits: [],
    }),
  })
  const section = await screen.findByRole("region", { name: "Findings" })
  const alert = (await within(section).findByText("Certificate changed")).closest("[role=alert]")
  expect(alert).toHaveTextContent(
    "The certificate this scan saw differs from the one the site's earlier scans saw. A renewal does this, and so can a Tor exit that intercepts the connection, so check when the site's certificate was issued.",
  )
  // A changed certificate is its own alert, not a gap in the findings.
  expect(within(section).queryByText("Findings may be missing")).not.toBeInTheDocument()
})

test("a site whose scan is still running says its findings show when it completes", async () => {
  openSite({ "GET /api/v1/sites/1/scans": json([running]) })
  const section = await screen.findByRole("region", { name: "Findings" })
  const empty = within(section).getByText(
    "No completed scan yet. Its findings show here when the current scan completes.",
  )
  expect(empty.closest('[data-slot="card"]')).toBeNull()
})

test("a site whose scans all ended without completing says how to get findings", async () => {
  openSite({ "GET /api/v1/sites/1/scans": json([{ ...running, status: "failed" }]) })
  const section = await screen.findByRole("region", { name: "Findings" })
  expect(
    within(section).getByText("No completed scan yet. Start a scan to see its findings here."),
  ).toBeInTheDocument()
})

// The scans' own empty state says how to start one, and nothing says it a
// second time below.
test("a site with no scans says to start one once", async () => {
  openSite({ "GET /api/v1/sites/1/scans": json([]) })
  expect(
    await screen.findByText("No scans of this site yet. Start a scan to check it."),
  ).toBeInTheDocument()
  expect(screen.queryByRole("region", { name: "Findings" })).not.toBeInTheDocument()
})
