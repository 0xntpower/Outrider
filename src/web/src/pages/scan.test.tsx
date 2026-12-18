import { render, screen, waitFor, within } from "@solidjs/testing-library"
import userEvent from "@testing-library/user-event"
import { expect, test, vi } from "vitest"
import { App } from "~/App"
import { accepted, type Handler, json, pending, type SentRequest, stubApi } from "~/test/api"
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
  has_session: false,
  urls: example.urls,
  hosts: example.hosts,
  status: "running",
  blocked_warning: false,
  blocked_reason: "",
  queued_at: "2026-12-02T09:00:00Z",
  started_at: "2026-12-02T09:00:05Z",
  runs: [
    {
      scanner: "nuclei",
      state: "running",
      phase: "templates 1200/18300",
      version: "3.4.10",
      started_at: "2026-12-02T09:00:06Z",
    },
    {
      scanner: "testssl",
      state: "completed",
      phase: "done",
      version: "3.2.1",
      started_at: "2026-12-02T09:00:06Z",
      finished_at: "2026-12-02T09:02:00Z",
    },
    {
      scanner: "zap",
      state: "running",
      phase: "spidering",
      version: "2.16.1",
      started_at: "2026-12-02T09:00:06Z",
    },
  ],
  refusals: [],
  other_hosts: [],
  third_party: [],
  coverage_warning: false,
  certificate_changed: false,
  exits: [],
}

const completed = {
  ...running,
  status: "completed",
  finished_at: "2026-12-02T10:00:00Z",
  runs: running.runs.map((run) => ({
    ...run,
    state: "completed",
    finished_at: "2026-12-02T10:00:00Z",
  })),
}

const noFindings = {
  has_baseline: false,
  findings: [],
  fixed: [],
  dismissed_count: 0,
  coverage_warning: false,
}

const sqlInjection = {
  id: 40,
  fingerprint: "e".repeat(64),
  scanner: "zap",
  rule_id: "40018",
  host: "example.com",
  title: "SQL Injection",
  severity: "high",
  locations: [{ url: "https://example.com/item?id=1", method: "GET", param: "id" }],
  location_count: 1,
  new: true,
  unknown: false,
  dismissed: false,
  dismissal_reason: "",
}

function openScan(routes: Record<string, Handler>): SentRequest[] {
  const requests = stubApi({
    "GET /api/v1/scans/9": json(running),
    "GET /api/v1/sites/1": json(example),
    "GET /api/v1/scans/9/findings": json(noFindings),
    ...routes,
  })
  history.pushState(null, "", "/scans/9")
  render(() => <App />)
  return requests
}

const writes = (requests: SentRequest[]) => requests.filter((r) => r.method !== "GET")

test("the scan page shows one row per scanner with its state, phase and version", async () => {
  openScan({})
  expect(await screen.findByRole("heading", { level: 1, name: "Attack scan" })).toBeInTheDocument()
  const zap = await screen.findByRole("row", { name: /zap/ })
  expect(within(zap).getByText("Running")).toBeInTheDocument()
  expect(within(zap).getByText("spidering")).toBeInTheDocument()
  expect(within(zap).getByText("2.16.1")).toBeInTheDocument()
  const nuclei = screen.getByRole("row", { name: /nuclei/ })
  expect(within(nuclei).getByText("templates 1200/18300")).toBeInTheDocument()
  expect(within(nuclei).getByText("3.4.10")).toBeInTheDocument()
  const testssl = screen.getByRole("row", { name: /testssl/ })
  expect(within(testssl).getByText("Completed")).toBeInTheDocument()
  expect(screen.getByText("https://www.example.com/login")).toBeInTheDocument()
})

test("the scan page's trail leads from Sites through the scan's site to it", async () => {
  openScan({})
  await expectTrail(
    [
      ["Sites", "/"],
      ["Example", "/sites/1"],
    ],
    "Attack scan",
  )
})

test("the scan page shows a skeleton while the scan loads", async () => {
  openScan({ "GET /api/v1/scans/9": pending })
  expect(await screen.findByRole("status", { name: "Loading the scan" })).toBeInTheDocument()
})

test("a scan that does not exist says so, with the way back to the sites", async () => {
  openScan({ "GET /api/v1/scans/9": json({ error: "no such scan", fields: {} }, 404) })
  const alert = await screen.findByRole("alert")
  expect(within(alert).getByText("Scan could not be loaded")).toBeInTheDocument()
  expect(within(alert).getByText("no such scan")).toBeInTheDocument()
  expect(within(trail()).getByRole("link", { name: "Sites" })).toHaveAttribute("href", "/")
})

test("a scanner that failed or timed out shows why, and the scan says it may miss findings", async () => {
  const timedOut = "stopped 4 min past its deadline"
  openScan({
    "GET /api/v1/scans/9": json({
      ...completed,
      runs: [
        { scanner: "nuclei", state: "timed_out", version: "3.4.10", error: timedOut },
        { scanner: "testssl", state: "failed", error: "runner restarted" },
        { scanner: "zap", state: "completed", version: "2.16.1" },
      ],
    }),
  })
  const nuclei = await screen.findByRole("row", { name: /nuclei/ })
  expect(within(nuclei).getByText("Timed out")).toBeInTheDocument()
  expect(within(nuclei).getByText(timedOut)).toBeInTheDocument()
  const testssl = screen.getByRole("row", { name: /testssl/ })
  expect(within(testssl).getByText("Failed")).toBeInTheDocument()
  expect(within(testssl).getByText("runner restarted")).toBeInTheDocument()
  expect(screen.getByRole("columnheader", { name: "Details" })).toBeInTheDocument()
  expect(screen.getByText("2 of 3 scanners did not complete")).toBeInTheDocument()
  expect(
    screen.getByText("This scan may be missing findings. The scanners below say why."),
  ).toBeInTheDocument()
})

// A run whose steps failed carries one error a line, as the runner joins
// them, and the page keeps them on lines of their own.
test("a run's errors each show on a line of their own", async () => {
  const errors =
    "prepare katana (crawling): create katana's home: mkdir /job/work/katana: no space left on device\nnuclei (scanning the start URLs) exited with code 1"
  openScan({
    "GET /api/v1/scans/9": json({
      ...completed,
      runs: [
        { scanner: "nuclei", state: "failed", version: "3.11.1 with katana 1.9.0", error: errors },
        { scanner: "testssl", state: "completed", version: "3.2.5" },
        { scanner: "zap", state: "completed", version: "2.17.1" },
      ],
    }),
  })
  const nuclei = await screen.findByRole("row", { name: /nuclei/ })
  const details = within(nuclei).getByText(/prepare katana/)
  expect(details.textContent).toBe(errors)
  expect(details).toHaveClass("whitespace-pre-line")
})

test("a scan whose scanners all completed has no missing-findings warning", async () => {
  openScan({ "GET /api/v1/scans/9": json(completed) })
  await screen.findByRole("row", { name: /zap/ })
  expect(screen.queryByText(/scanners did not complete/)).not.toBeInTheDocument()
})

// ZAP's Client Spider and katana's browser both submit forms, so only Attack
// runs them, and katana runs at Attack alone.
test("the scan page says which crawlers a Safe scan runs", async () => {
  const note =
    "Safe scans crawl with ZAP's traditional spider alone, without a browser. Attack scans also crawl with katana's and ZAP's browsers, which submit forms."
  openScan({ "GET /api/v1/scans/9": json({ ...running, level: "safe" }) })
  const scanners = await screen.findByRole("region", { name: "Scanners" })
  await within(scanners).findByRole("row", { name: /zap/ })
  expect(within(scanners).getByText(note)).toBeInTheDocument()
})

test("the scan page says nothing of the browser for an Attack scan", async () => {
  openScan({})
  const scanners = await screen.findByRole("region", { name: "Scanners" })
  await within(scanners).findByRole("row", { name: /zap/ })
  expect(within(scanners).queryByText(/crawl with/)).not.toBeInTheDocument()
})

test("the scanners table leaves the Details column out when no run has details", async () => {
  openScan({ "GET /api/v1/scans/9": json(completed) })
  await screen.findByRole("row", { name: /zap/ })
  expect(screen.getByRole("columnheader", { name: "Version" })).toBeInTheDocument()
  expect(screen.queryByRole("columnheader", { name: "Details" })).not.toBeInTheDocument()
  expect(within(screen.getByRole("row", { name: /zap/ })).getAllByRole("cell")).toHaveLength(4)
})

test("a failed scan says why", async () => {
  openScan({
    "GET /api/v1/scans/9": json({
      ...running,
      status: "failed",
      error: "Outrider restarted mid-scan",
      finished_at: "2026-12-02T09:30:00Z",
      runs: running.runs.map((run) => ({ ...run, state: "failed" })),
    }),
  })
  expect(await screen.findByText("Scan failed")).toBeInTheDocument()
  expect(screen.getByText("Outrider restarted mid-scan")).toBeInTheDocument()
})

test("in a session scan, zap shows no phase and says so", async () => {
  openScan({
    "GET /api/v1/scans/9": json({
      ...running,
      has_session: true,
      runs: [{ scanner: "zap", state: "running", version: "2.16.1" }],
    }),
  })
  const zap = await screen.findByRole("row", { name: /zap/ })
  expect(within(zap).getByText("Not shown in a session scan")).toBeInTheDocument()
})

test("a stopped run's findings are marked partial, and a stopped zap run says it kept none", async () => {
  openScan({
    "GET /api/v1/scans/9": json({
      ...running,
      status: "cancelled",
      finished_at: "2026-12-02T09:30:00Z",
      runs: [
        {
          scanner: "nuclei",
          state: "cancelled",
          phase: "templates 10/18300",
          started_at: "2026-12-02T09:00:06Z",
        },
        // Cancelled while it waited for its job.
        { scanner: "testssl", state: "cancelled" },
        {
          scanner: "zap",
          state: "timed_out",
          error: "stopped 4 min past its deadline",
          started_at: "2026-12-02T09:00:06Z",
        },
      ],
    }),
  })
  const nuclei = await screen.findByRole("row", { name: /nuclei/ })
  expect(within(nuclei).getByText("Partial")).toHaveAttribute("data-slot", "badge")
  expect(within(nuclei).queryByText(/kept|marked partial/)).not.toBeInTheDocument()
  const testssl = screen.getByRole("row", { name: /testssl/ })
  expect(within(testssl).getByText("Stopped before it started.")).toBeInTheDocument()
  expect(within(testssl).queryByText("Partial")).not.toBeInTheDocument()
  const zap = screen.getByRole("row", { name: /zap/ })
  expect(within(zap).getByText("Kept no findings.")).toBeInTheDocument()
  expect(within(zap).queryByText("Partial")).not.toBeInTheDocument()
  expect(within(zap).getByText("stopped 4 min past its deadline")).toBeInTheDocument()
})

test("the scan page polls every 2 s while the scan is queued or running, and stops after", async () => {
  vi.useFakeTimers({ shouldAdvanceTime: true })
  let scan: Handler = json({ ...running, status: "queued", started_at: undefined })
  const requests = stubApi({
    "GET /api/v1/scans/9": (init) => scan(init),
    "GET /api/v1/sites/1": json(example),
    "GET /api/v1/scans/9/findings": json(noFindings),
  })
  history.pushState(null, "", "/scans/9")
  render(() => <App />)
  await screen.findByRole("heading", { level: 1, name: "Attack scan" })
  const reads = () => requests.filter((r) => r.path === "/api/v1/scans/9").length
  expect(reads()).toBe(1)
  await vi.advanceTimersByTimeAsync(1500)
  expect(reads()).toBe(1)
  await vi.advanceTimersByTimeAsync(600)
  expect(reads()).toBe(2)
  scan = json(running)
  await vi.advanceTimersByTimeAsync(2000)
  expect(reads()).toBe(3)
  scan = json(completed)
  await vi.advanceTimersByTimeAsync(2000)
  expect(reads()).toBe(4)
  await waitFor(() =>
    expect(
      within(screen.getByRole("row", { name: /zap/ })).getByText("Completed"),
    ).toBeInTheDocument(),
  )
  await vi.advanceTimersByTimeAsync(20_000)
  expect(reads()).toBe(4)
})

test("a poll that fails says so above the scan it last loaded, and Retry loads it again", async () => {
  vi.useFakeTimers({ shouldAdvanceTime: true })
  let scan: Handler = json(running)
  stubApi({
    "GET /api/v1/scans/9": (init) => scan(init),
    "GET /api/v1/sites/1": json(example),
    "GET /api/v1/scans/9/findings": json(noFindings),
  })
  history.pushState(null, "", "/scans/9")
  render(() => <App />)
  const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime })
  await screen.findByRole("row", { name: /zap/ })
  scan = json({ error: "internal error", fields: {} }, 500)
  // The poll, then the query's three retries.
  await vi.advanceTimersByTimeAsync(2000 + 8000)
  expect(await screen.findByText("Scan could not be refreshed")).toBeInTheDocument()
  expect(
    screen.getByText("Outrider failed on this request. Check its log for the cause, then retry."),
  ).toBeInTheDocument()
  expect(
    within(screen.getByRole("row", { name: /zap/ })).getByText("spidering"),
  ).toBeInTheDocument()
  scan = json(completed)
  await user.click(screen.getByRole("button", { name: "Retry" }))
  await waitFor(() =>
    expect(screen.queryByText("Scan could not be refreshed")).not.toBeInTheDocument(),
  )
  expect(
    within(screen.getByRole("row", { name: /zap/ })).getByText("Completed"),
  ).toBeInTheDocument()
})

test("the export button leaves the scan's export to the browser, not the router", async () => {
  openScan({})
  const user = userEvent.setup()
  const link = await screen.findByRole("link", { name: "Export report" })
  expect(link).toHaveAttribute("href", "/api/v1/scans/9/export")
  // jsdom cannot follow a link, so the click stops at the window, after the
  // router's own listener on the document has seen it.
  window.addEventListener("click", (event) => event.preventDefault(), { once: true })
  await user.click(link)
  expect(location.pathname).toBe("/scans/9")
  expect(screen.getByRole("heading", { level: 1, name: "Attack scan" })).toBeInTheDocument()
})

test("cancelling asks first, and Keep scan sends nothing", async () => {
  const requests = openScan({})
  const user = userEvent.setup()
  const trigger = await screen.findByRole("button", { name: "Cancel scan" })
  await user.click(trigger)
  const dialog = await screen.findByRole("alertdialog", { name: "Cancel this scan?" })
  expect(
    within(dialog).getByText(
      "Each scanner stops and keeps what it found so far, marked partial, apart from zap, which keeps nothing.",
    ),
  ).toBeInTheDocument()
  const keep = within(dialog).getByRole("button", { name: "Keep scan" })
  await waitFor(() => expect(keep).toHaveFocus())
  await user.click(keep)
  await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument())
  expect(trigger).toHaveFocus()
  expect(writes(requests)).toEqual([])
})

test("a confirmed cancel goes out as JSON with no body, and the page says the scan is stopping", async () => {
  const requests = openScan({ "POST /api/v1/scans/9/cancel": accepted })
  const user = userEvent.setup()
  await user.click(await screen.findByRole("button", { name: "Cancel scan" }))
  const dialog = await screen.findByRole("alertdialog", { name: "Cancel this scan?" })
  await user.click(within(dialog).getByRole("button", { name: "Cancel scan" }))
  await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument())
  expect(await screen.findByText("Cancel requested")).toBeInTheDocument()
  expect(screen.getByText("The scan ends once its scanners have stopped.")).toBeInTheDocument()
  // A second cancel would do nothing, so its trigger is gone, and focus
  // goes to what the first one did.
  expect(screen.queryByRole("button", { name: "Cancel scan" })).not.toBeInTheDocument()
  // A status, not an alert: focus moves to it, and a screen reader would
  // read an alert a second time.
  const notice = screen
    .getAllByRole("status")
    .find((status) => within(status).queryByText("Cancel requested") !== null)
  expect(notice).toBeDefined()
  await waitFor(() => expect(notice).toHaveFocus())
  const cancel = writes(requests)
  expect(cancel.map((r) => `${r.method} ${r.path}`)).toEqual(["POST /api/v1/scans/9/cancel"])
  // The server's request guard refuses a write that is not marked as JSON,
  // a bodiless one included.
  expect(new Headers(cancel[0]?.init?.headers).get("Content-Type")).toBe("application/json")
  expect(cancel[0]?.init?.body).toBeUndefined()
})

test("a cancel the server refuses keeps the dialog open with its message", async () => {
  openScan({
    "POST /api/v1/scans/9/cancel": json({ error: "This scan has already ended.", fields: {} }, 409),
  })
  const user = userEvent.setup()
  await user.click(await screen.findByRole("button", { name: "Cancel scan" }))
  const dialog = await screen.findByRole("alertdialog", { name: "Cancel this scan?" })
  await user.click(within(dialog).getByRole("button", { name: "Cancel scan" }))
  expect(await within(dialog).findByText("This scan has already ended.")).toBeInTheDocument()
  expect(within(dialog).getByText("Scan not cancelled")).toBeInTheDocument()
  expect(screen.getByRole("alertdialog", { name: "Cancel this scan?" })).toBeInTheDocument()
})

test("a scan that ends while its cancel dialog is open keeps the dialog, and the refusal says why", async () => {
  vi.useFakeTimers({ shouldAdvanceTime: true })
  let scan: Handler = json(running)
  stubApi({
    "GET /api/v1/scans/9": (init) => scan(init),
    "GET /api/v1/sites/1": json(example),
    "GET /api/v1/scans/9/findings": json(noFindings),
    "POST /api/v1/scans/9/cancel": json({ error: "This scan has already ended.", fields: {} }, 409),
  })
  history.pushState(null, "", "/scans/9")
  render(() => <App />)
  const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime })
  await user.click(await screen.findByRole("button", { name: "Cancel scan" }))
  const dialog = await screen.findByRole("alertdialog", { name: "Cancel this scan?" })
  scan = json(completed)
  await vi.advanceTimersByTimeAsync(2100)
  // The dialog makes the rest of the page inert, so its rows are hidden.
  await waitFor(() =>
    expect(
      within(screen.getByRole("row", { name: /zap/, hidden: true })).getByText("Completed"),
    ).toBeInTheDocument(),
  )
  expect(screen.getByRole("alertdialog", { name: "Cancel this scan?" })).toBeInTheDocument()
  await user.click(within(dialog).getByRole("button", { name: "Cancel scan" }))
  expect(await within(dialog).findByText("This scan has already ended.")).toBeInTheDocument()
})

test("a scan that has ended cannot be cancelled", async () => {
  openScan({ "GET /api/v1/scans/9": json(completed) })
  await screen.findByRole("row", { name: /zap/ })
  expect(screen.queryByRole("button", { name: "Cancel scan" })).not.toBeInTheDocument()
})

// What fixes each kind: a start URL for a host the owner did not name, a
// site that answers for one that could not be reached.
test.each([
  {
    kind: "refused",
    reasons: ["host out of scope"],
    text: "Outrider refused these destinations, so what they serve was not scanned. To scan another host, add a start URL on it.",
  },
  {
    kind: "unreachable",
    reasons: ["unreachable"],
    text: "Outrider could not reach these destinations, so what they serve was not scanned. Check that the site is up and reachable from Outrider, then scan again.",
  },
  {
    kind: "both",
    reasons: ["host out of scope", "unreachable"],
    text: "Outrider refused or could not reach these destinations, so what they serve was not scanned. Add a start URL on a host to scan it, and check that an unreachable host is up.",
  },
])("the coverage warning names the next step when destinations were $kind", async (c) => {
  openScan({
    "GET /api/v1/scans/9": json({
      ...completed,
      refusals: c.reasons.map((reason, i) => ({ host: `h${i}.example.com`, port: 443, reason })),
      coverage_warning: true,
    }),
  })
  expect(await screen.findByText("Coverage cut short")).toBeInTheDocument()
  expect(screen.getByText(c.text)).toBeInTheDocument()
})

// A host egress could not connect to is listed with the refusals, as
// unreachable, and the copy does not call it refused.
test("the coverage warning and the destinations not reached show, grouped by host", async () => {
  openScan({
    "GET /api/v1/scans/9": json({
      ...completed,
      refusals: [
        { host: "cdn.example.net", port: 80, reason: "host out of scope" },
        { host: "cdn.example.net", port: 443, reason: "host out of scope" },
        { host: "example.com", port: 80, reason: "unreachable" },
        { host: "intranet.example.com", port: 443, reason: "not a public address" },
      ],
      coverage_warning: true,
    }),
  })
  expect(await screen.findByText("Coverage cut short")).toBeInTheDocument()
  expect(
    screen.getByText(
      "Outrider refused or could not reach these destinations, so what they serve was not scanned. Add a start URL on a host to scan it, and check that an unreachable host is up.",
    ),
  ).toBeInTheDocument()
  expect(
    screen.getByRole("heading", { level: 2, name: "Destinations not reached" }),
  ).toBeInTheDocument()
  expect(screen.getByRole("columnheader", { name: "Reason" })).toBeInTheDocument()
  const site = screen.getByRole("row", { name: /^example[.]com/ })
  expect(within(site).getByText("Port 80, unreachable")).toBeInTheDocument()
  const cdn = screen.getByRole("row", { name: /cdn\.example\.net/ })
  expect(within(cdn).getByText("Port 80, host out of scope")).toBeInTheDocument()
  expect(within(cdn).getByText("Port 443, host out of scope")).toBeInTheDocument()
  const intranet = screen.getByRole("row", { name: /intranet\.example\.com/ })
  expect(within(intranet).getByText("Port 443, not a public address")).toBeInTheDocument()
})

test("a scan with no refused destinations shows no coverage warning", async () => {
  openScan({ "GET /api/v1/scans/9": json(completed) })
  await screen.findByRole("row", { name: /zap/ })
  expect(screen.queryByText("Coverage cut short")).not.toBeInTheDocument()
  expect(
    screen.queryByRole("heading", { name: "Destinations not reached" }),
  ).not.toBeInTheDocument()
  expect(screen.queryByText("Not fetched from other sites")).not.toBeInTheDocument()
})

// The fonts, analytics and CDN files a page loads from other sites are not
// the site's, so the page lists their hosts apart, once each, and they never
// set the coverage warning on their own. A start URL that redirects to
// another site does cut coverage, and the server lists it with the refusals,
// which the note says.
test("hosts of other sites are listed apart, with no coverage warning", async () => {
  const outOfScope = "host out of scope"
  openScan({
    "GET /api/v1/scans/9": json({
      ...completed,
      third_party: [
        { host: "fonts.example.net", port: 443, reason: outOfScope },
        { host: "static.third-party.invalid", port: 80, reason: outOfScope },
        { host: "static.third-party.invalid", port: 443, reason: outOfScope },
      ],
    }),
  })
  const list = await screen.findByRole("list", { name: "Not fetched from other sites" })
  const hosts = within(list)
    .getAllByRole("listitem")
    .map((item) => item.textContent)
  expect(hosts).toEqual(["fonts.example.net", "static.third-party.invalid"])
  expect(
    screen.getByText(
      "These alone do not cut coverage. A start URL that redirects to another site does, and a scan without a session lists it above.",
    ),
  ).toBeInTheDocument()
  expect(screen.queryByText("Coverage cut short")).not.toBeInTheDocument()
  expect(
    screen.queryByRole("heading", { name: "Destinations not reached" }),
  ).not.toBeInTheDocument()
})

test("hosts of other sites show beside a coverage warning about the site's own", async () => {
  openScan({
    "GET /api/v1/scans/9": json({
      ...completed,
      refusals: [{ host: "example.com", port: 443, reason: "unreachable" }],
      third_party: [{ host: "fonts.example.net", port: 443, reason: "host out of scope" }],
      coverage_warning: true,
    }),
  })
  expect(await screen.findByText("Coverage cut short")).toBeInTheDocument()
  const site = screen.getByRole("row", { name: /^example\.com/ })
  expect(within(site).getByText("Port 443, unreachable")).toBeInTheDocument()
  expect(screen.queryByRole("row", { name: /fonts\.example\.net/ })).not.toBeInTheDocument()
  const list = screen.getByRole("list", { name: "Not fetched from other sites" })
  expect(within(list).getByText("fonts.example.net")).toBeInTheDocument()
})

// Pages often load from other hosts of the site, such as an API or a CDN
// host, which no start URL names. The scan did not reach what they serve, but
// a start URL on one scans it, so the page lists them as a hint, once each
// with a port no scheme implies, and never as a coverage warning.
test("other hosts of the site are a hint, with no coverage warning", async () => {
  const outOfScope = "host out of scope"
  openScan({
    "GET /api/v1/scans/9": json({
      ...completed,
      other_hosts: [
        { host: "2001:db8::1", port: 8443, reason: "port not allowed" },
        { host: "api.example.com", port: 443, reason: outOfScope },
        { host: "cdn.example.com", port: 80, reason: outOfScope },
        { host: "cdn.example.com", port: 443, reason: outOfScope },
        { host: "example.com", port: 8443, reason: "port not allowed" },
      ],
      third_party: [{ host: "fonts.example.net", port: 443, reason: outOfScope }],
    }),
  })
  const list = await screen.findByRole("list", { name: "Other hosts of the site" })
  const hosts = within(list)
    .getAllByRole("listitem")
    .map((item) => item.textContent)
  expect(hosts).toEqual([
    "[2001:db8::1]:8443",
    "api.example.com",
    "cdn.example.com",
    "example.com:8443",
  ])
  expect(
    screen.getByText("Pages also load from these hosts. Add one as a start URL to scan it."),
  ).toBeInTheDocument()
  expect(screen.queryByText("Coverage cut short")).not.toBeInTheDocument()
  expect(
    screen.queryByRole("heading", { name: "Destinations not reached" }),
  ).not.toBeInTheDocument()
  expect(screen.queryByRole("alert")).not.toBeInTheDocument()
  const others = screen.getByRole("list", { name: "Not fetched from other sites" })
  expect(within(others).getByText("fonts.example.net")).toBeInTheDocument()
})

test("a scan that refused no other host of the site shows no hint", async () => {
  openScan({ "GET /api/v1/scans/9": json(completed) })
  await screen.findByRole("row", { name: /zap/ })
  expect(screen.queryByText("Other hosts of the site")).not.toBeInTheDocument()
})

test("the scan page lists the scan's findings", async () => {
  openScan({
    "GET /api/v1/scans/9": json(completed),
    "GET /api/v1/scans/9/findings": json({ ...noFindings, findings: [sqlInjection] }),
  })
  const section = await screen.findByRole("region", { name: "Findings" })
  const finding = await within(section).findByRole("button", { name: /SQL Injection/ })
  expect(within(finding).getByText("High")).toBeInTheDocument()
  expect(within(finding).getByText("New")).toBeInTheDocument()
})

test("the scan page reads the findings again when a scanner ends, not on every poll", async () => {
  vi.useFakeTimers({ shouldAdvanceTime: true })
  let scan: Handler = json(running)
  const requests = stubApi({
    "GET /api/v1/scans/9": (init) => scan(init),
    "GET /api/v1/sites/1": json(example),
    "GET /api/v1/scans/9/findings": json(noFindings),
  })
  history.pushState(null, "", "/scans/9")
  render(() => <App />)
  expect(
    await screen.findByText("No findings yet. Each scanner's findings show here when it ends."),
  ).toBeInTheDocument()
  const reads = () => requests.filter((r) => r.path === "/api/v1/scans/9/findings").length
  expect(reads()).toBe(1)
  await vi.advanceTimersByTimeAsync(4100)
  expect(reads()).toBe(1)
  // zap ends, nuclei still runs.
  scan = json({
    ...running,
    runs: running.runs.map((run) => (run.scanner === "zap" ? { ...run, state: "completed" } : run)),
  })
  await vi.advanceTimersByTimeAsync(2000)
  await waitFor(() => expect(reads()).toBe(2))
  await vi.advanceTimersByTimeAsync(4000)
  expect(reads()).toBe(2)
})

/** The value of the scan's fact labelled label. */
function fact(label: string): Element | null {
  return screen.getByText(label, { selector: "dt" }).nextElementSibling
}

/** The alert titled title. An alert takes no name from its content, so it
 *  is found by its title. */
async function findAlert(title: string): Promise<HTMLElement> {
  const heading = await screen.findByText(title)
  const alert = heading.closest<HTMLElement>("[role=alert]")
  if (alert === null) throw new Error(`${title} is not in an alert`)
  return alert
}

// It names no culprit: a Tor scan no start URL answered, or one whose Tor
// stopped, reads as blocked too, and neither is the site's doing.
const blockedTitle = "This scan was blocked or could not reach the site"

const certificateSentence =
  "The certificate this scan saw differs from the one the site's earlier scans saw. A renewal does this, and so can a Tor exit that intercepts the connection, so check when the site's certificate was issued."

const exits = [
  {
    fingerprint: "9715C81BA8C5B0C698882035F75C67D6D643DBE3",
    nickname: "relayon0108",
    address: "185.220.101.4",
  },
  // An exit that had left Tor's consensus when Outrider asked for it.
  { fingerprint: "F5E7B9D1C3A5E7B9D1C3A5E7B9D1C3A5E7B9D1C3", nickname: "Unnamed", address: "" },
]

test("shows the route", async () => {
  openScan({})
  await screen.findByRole("heading", { level: 1, name: "Attack scan" })
  expect(fact("Route")).toHaveTextContent(/^Direct$/)
})

test("shows the route of a scan through Tor", async () => {
  openScan({ "GET /api/v1/scans/9": json({ ...running, route: "tor" }) })
  await screen.findByRole("heading", { level: 1, name: "Attack scan" })
  expect(fact("Route")).toHaveTextContent(/^Through Tor$/)
})

test("shows the blocked warning with its reason", async () => {
  const reason =
    "Blocked through Tor at the end: https://example.com/. zap met a challenge or a wall status in 74% of its 1200 answers."
  openScan({
    "GET /api/v1/scans/9": json({
      ...completed,
      route: "tor",
      blocked_warning: true,
      blocked_reason: reason,
    }),
  })
  const alert = await findAlert(blockedTitle)
  expect(within(alert).getByText(reason)).toBeInTheDocument()
  expect(
    within(alert).getByText("Findings may be missing, so this is not a clean result."),
  ).toBeInTheDocument()
  // As the coverage warning is: a warn alert with a title over what happened.
  expect(alert).toHaveClass("border-warning/40")
  // Its status reads Completed, so a mark beside it says it was blocked.
  const header = screen.getByRole("heading", { level: 1, name: "Attack scan" }).parentElement
  if (header === null) throw new Error("the title has no parent")
  // Completed is muted beside it, so the header never reads plainly done.
  expect(within(header).getByText("Completed")).toHaveAttribute("data-variant", "muted")
  expect(within(header).getByText("Blocked")).toHaveAttribute("data-slot", "badge")
  expect(within(header).getByText("Blocked")).toHaveAttribute("data-variant", "neutral")
})

// The Scanners table of a blocked scan reads no cleaner than its header: a
// run that completed is muted as the scan's status is, and a run that failed
// keeps its tone.
test("a blocked scan's completed runs are muted, and a failed run keeps its tone", async () => {
  openScan({
    "GET /api/v1/scans/9": json({
      ...completed,
      blocked_warning: true,
      blocked_reason: "zap met a challenge or a wall status in 74% of its 1200 answers.",
      runs: [
        { scanner: "nuclei", state: "completed", version: "3.4.10" },
        { scanner: "testssl", state: "failed", error: "runner restarted" },
        { scanner: "zap", state: "completed", version: "2.16.1" },
      ],
    }),
  })
  const scanners = await screen.findByRole("region", { name: "Scanners" })
  for (const name of [/nuclei/, /zap/]) {
    const row = await within(scanners).findByRole("row", { name })
    expect(within(row).getByText("Completed")).toHaveAttribute("data-variant", "muted")
  }
  const testssl = within(scanners).getByRole("row", { name: /testssl/ })
  expect(within(testssl).getByText("Failed")).toHaveAttribute("data-variant", "bad")
})

test("a scan that was not blocked keeps its completed runs in the ok tone", async () => {
  openScan({ "GET /api/v1/scans/9": json(completed) })
  const zap = await screen.findByRole("row", { name: /zap/ })
  expect(within(zap).getByText("Completed")).toHaveAttribute("data-variant", "ok")
})

// A scanner opens its share reason, and the page keeps its name as the
// server wrote it, as every other line of the page does.
test("keeps a scanner's name in the blocked reason as the server wrote it", async () => {
  const reason = "zap met a challenge or a wall status in 74% of its 1200 answers."
  openScan({
    "GET /api/v1/scans/9": json({ ...completed, blocked_warning: true, blocked_reason: reason }),
  })
  const alert = await findAlert(blockedTitle)
  expect(within(alert).getByText(reason)).not.toHaveClass("first-letter:uppercase")
})

const blockedAtStart = "Blocked through Tor: the site challenged or refused Tor"

const failedBlocked = {
  ...running,
  route: "tor",
  status: "failed",
  error: blockedAtStart,
  blocked_warning: true,
  blocked_reason: blockedAtStart,
  runs: running.runs.map((run) => ({ ...run, state: "cancelled" })),
}

// A Tor scan blocked at its start fails with the blocked reason as its
// error, which Scan failed already gives.
test("a scan that failed blocked at its start gives the reason once", async () => {
  openScan({ "GET /api/v1/scans/9": json(failedBlocked) })
  const alert = await findAlert(blockedTitle)
  expect(within(alert).queryByText(blockedAtStart)).not.toBeInTheDocument()
  expect(
    within(alert).getByText("Findings may be missing, so this is not a clean result."),
  ).toBeInTheDocument()
  expect(within(await findAlert("Scan failed")).getByText(blockedAtStart)).toBeInTheDocument()
  expect(screen.getAllByText(blockedAtStart)).toHaveLength(1)
})

test("a scan that failed for another reason still gives the blocked reason", async () => {
  const reason = "Blocked through Tor at the start: https://example.com/."
  openScan({
    "GET /api/v1/scans/9": json({
      ...failedBlocked,
      error: "Outrider restarted mid-scan",
      blocked_reason: reason,
    }),
  })
  const alert = await findAlert(blockedTitle)
  expect(within(alert).getByText(reason)).toBeInTheDocument()
})

test("a scan the site did not block has no blocked warning", async () => {
  openScan({ "GET /api/v1/scans/9": json(completed) })
  await screen.findByRole("row", { name: /zap/ })
  expect(screen.queryByText(blockedTitle)).not.toBeInTheDocument()
})

test("shows a changed certificate", async () => {
  openScan({ "GET /api/v1/scans/9": json({ ...completed, certificate_changed: true }) })
  const alert = await findAlert("Certificate changed")
  expect(within(alert).getByText(certificateSentence)).toBeInTheDocument()
  expect(alert).toHaveClass("border-warning/40")
})

test("a scan that saw the site's usual certificate says nothing of it", async () => {
  openScan({ "GET /api/v1/scans/9": json(completed) })
  await screen.findByRole("row", { name: /zap/ })
  expect(screen.queryByText("Certificate changed")).not.toBeInTheDocument()
})

test("lists the exits of a Tor scan", async () => {
  openScan({ "GET /api/v1/scans/9": json({ ...running, route: "tor", exits }) })
  const section = await screen.findByRole("region", { name: "Tor exits" })
  expect(within(section).getByRole("columnheader", { name: "Nickname" })).toBeInTheDocument()
  expect(within(section).getByRole("columnheader", { name: "Fingerprint" })).toBeInTheDocument()
  expect(within(section).getByRole("columnheader", { name: "Address" })).toBeInTheDocument()
  const relay = within(section).getByRole("row", { name: /relayon0108/ })
  expect(within(relay).getByText("9715C81BA8C5B0C698882035F75C67D6D643DBE3")).toBeInTheDocument()
  expect(within(relay).getByText("185.220.101.4")).toBeInTheDocument()
  const gone = within(section).getByRole("row", { name: /Unnamed/ })
  expect(within(gone).getByText("F5E7B9D1C3A5E7B9D1C3A5E7B9D1C3A5E7B9D1C3")).toBeInTheDocument()
  expect(within(gone).getByText("Not known")).toBeInTheDocument()
})

test("a Tor scan with no exits yet says none are recorded yet", async () => {
  openScan({ "GET /api/v1/scans/9": json({ ...running, route: "tor" }) })
  const section = await screen.findByRole("region", { name: "Tor exits" })
  expect(within(section).getByText("None recorded yet.")).toBeInTheDocument()
  expect(within(section).queryByRole("table")).not.toBeInTheDocument()
})

// An ended scan records no more, so the list does not say yet.
test("a Tor scan that ended with no exits says none were recorded", async () => {
  openScan({ "GET /api/v1/scans/9": json({ ...completed, route: "tor" }) })
  const section = await screen.findByRole("region", { name: "Tor exits" })
  expect(within(section).getByText("None recorded.")).toBeInTheDocument()
})

test("has no exits section for a direct scan", async () => {
  openScan({ "GET /api/v1/scans/9": json(completed) })
  await screen.findByRole("row", { name: /zap/ })
  expect(screen.queryByRole("region", { name: "Tor exits" })).not.toBeInTheDocument()
  expect(screen.queryByText(/None recorded/)).not.toBeInTheDocument()
})

// A start URL that redirects to another site cuts coverage, and the server
// lists its host with the refusals, the reason naming the start URL.
test("the coverage warning covers a start URL that redirects to another site", async () => {
  openScan({
    "GET /api/v1/scans/9": json({
      ...completed,
      refusals: [
        {
          host: "login.example.net",
          port: 443,
          reason: "the start URL https://www.example.com/login redirects to this host",
        },
      ],
      coverage_warning: true,
    }),
  })
  const alert = await findAlert("Coverage cut short")
  expect(alert).toHaveTextContent(
    "Outrider refused these destinations, so what they serve was not scanned. To scan another host, add a start URL on it.",
  )
  const row = screen.getByRole("row", { name: /login\.example\.net/ })
  expect(
    within(row).getByText(
      "Port 443, the start URL https://www.example.com/login redirects to this host",
    ),
  ).toBeInTheDocument()
})
