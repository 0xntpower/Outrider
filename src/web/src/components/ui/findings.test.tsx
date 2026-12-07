import { render, screen, waitFor, within } from "@solidjs/testing-library"
import { QueryClient, QueryClientProvider } from "@tanstack/solid-query"
import userEvent from "@testing-library/user-event"
import { createSignal } from "solid-js"
import { expect, test, vi } from "vitest"
import type { Finding, FindingsView, MarkedFinding, Scan } from "~/api/types"
import {
  type Handler,
  json,
  noContent,
  pending,
  type SentRequest,
  sentBody,
  stubApi,
} from "~/test/api"
import { Findings } from "./findings"

const completed: Scan = {
  id: 9,
  site_id: 1,
  level: "safe",
  route: "direct",
  has_session: false,
  urls: ["https://example.com/"],
  hosts: ["example.com"],
  status: "completed",
  blocked_warning: false,
  blocked_reason: "",
  queued_at: "2026-12-02T09:00:00Z",
  started_at: "2026-12-02T09:00:05Z",
  finished_at: "2026-12-02T10:00:00Z",
  runs: [
    { scanner: "nuclei", state: "completed" },
    { scanner: "testssl", state: "cancelled" },
    { scanner: "zap", state: "completed" },
  ],
}

const exposedGit: MarkedFinding = {
  id: 30,
  fingerprint: "0".repeat(64),
  scanner: "nuclei",
  rule_id: "git-config",
  host: "example.com",
  title: "Exposed Git configuration",
  severity: "critical",
  locations: [{ url: "https://example.com/.git/config", method: "GET" }],
  location_count: 1,
  new: false,
  unknown: false,
  dismissed: false,
  dismissal_reason: "",
}

const xss: MarkedFinding = {
  id: 31,
  fingerprint: "a".repeat(64),
  scanner: "zap",
  rule_id: "40012",
  host: "example.com",
  title: "Cross Site Scripting (Reflected)",
  severity: "high",
  confidence: "medium",
  cwe: 79,
  description: "The search page echoes its q parameter into the page unencoded.",
  solution: "Encode every value the page echoes.",
  references: [
    "https://owasp.org/www-community/attacks/xss/",
    "javascript:alert(1)",
    "//files.example.com/share",
  ],
  locations: [
    {
      url: "https://example.com/search?q=1",
      method: "GET",
      param: "q",
      evidence: "<script>alert(1)</script>",
    },
    { url: "https://example.com/comment", method: "POST", param: "body" },
  ],
  location_count: 142,
  new: true,
  unknown: false,
  dismissed: false,
  dismissal_reason: "",
}

const breach: MarkedFinding = {
  id: 32,
  fingerprint: "b".repeat(64),
  scanner: "testssl",
  rule_id: "BREACH",
  host: "example.com",
  title: "BREACH",
  severity: "medium",
  locations: [{ url: "https://example.com/" }],
  location_count: 1,
  partial: true,
  new: false,
  unknown: true,
  dismissed: false,
  dismissal_reason: "",
}

const noCsp: MarkedFinding = {
  id: 33,
  fingerprint: "c".repeat(64),
  scanner: "nuclei",
  rule_id: "missing-csp",
  host: "example.com",
  title: "Missing Content-Security-Policy",
  severity: "info",
  locations: [{ url: "https://example.com/" }],
  location_count: 1,
  new: false,
  unknown: false,
  dismissed: true,
  dismissal_reason: "The CDN sets it",
}

const oldCookie: Finding = {
  id: 20,
  fingerprint: "d".repeat(64),
  scanner: "zap",
  rule_id: "10010",
  host: "example.com",
  title: "Cookie without HttpOnly",
  severity: "low",
  locations: [{ url: "https://example.com/" }],
  location_count: 1,
}

// In the server's order: by severity, most severe first.
const view: FindingsView = {
  has_baseline: true,
  baseline_scan_id: 7,
  findings: [exposedGit, xss, breach, noCsp],
  fixed: [oldCookie],
  dismissed_count: 1,
  coverage_warning: false,
}

const noFindings: FindingsView = {
  has_baseline: false,
  findings: [],
  fixed: [],
  dismissed_count: 0,
  coverage_warning: false,
}

const findingsPath = "GET /api/v1/scans/9/findings"

/** Renders the findings of scan, which may change, as the scan page's poll
 *  or the site page's latest completed scan changes it. */
function mount(scan: () => Scan) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  render(() => (
    <QueryClientProvider client={client}>
      <Findings scan={scan()} />
    </QueryClientProvider>
  ))
}

function renderFindings(routes: Record<string, Handler>, scan: Scan = completed): SentRequest[] {
  const requests = stubApi({ [findingsPath]: json(view), ...routes })
  mount(() => scan)
  return requests
}

/** The trigger that opens the finding titled title. */
const findingButton = (title: string) =>
  screen.findByRole("button", { name: new RegExp(title.replace(/[()]/g, "\\$&")) })

/** The titles of the findings listed, in their order. */
const listedTitles = () =>
  screen.getAllByRole("heading", { level: 3 }).map((heading) => heading.textContent ?? "")

const writes = (requests: SentRequest[]) => requests.filter((r) => r.method !== "GET")

/** The alert titled title. An alert takes no name from its content, so it
 *  is found by its title. */
async function findAlert(title: string): Promise<HTMLElement> {
  const heading = await screen.findByText(title)
  const alert = heading.closest<HTMLElement>("[role=alert]")
  if (alert === null) throw new Error(`${title} is not in an alert`)
  return alert
}

/** The notice of a dismissal change titled title, found as findAlert finds
 *  an alert. It is a status, not an alert: focus moves to it, and a screen
 *  reader would read an alert a second time. */
async function findNotice(title: string): Promise<HTMLElement> {
  const heading = await screen.findByText(title)
  const notice = heading.closest<HTMLElement>("[role=status]")
  if (notice === null) throw new Error(`${title} is not in a status`)
  return notice
}

test("findings are listed by severity, most severe first, each with its severity", async () => {
  renderFindings({})
  const git = await findingButton("Exposed Git configuration")
  expect(within(git).getByText("Critical")).toBeInTheDocument()
  expect(within(await findingButton("Cross Site Scripting")).getByText("High")).toBeInTheDocument()
  expect(within(await findingButton("BREACH")).getByText("Medium")).toBeInTheDocument()
  const titles = listedTitles()
  expect(titles[0]).toContain("Exposed Git configuration")
  expect(titles[1]).toContain("Cross Site Scripting (Reflected)")
  expect(titles[2]).toContain("BREACH")
})

test("a finding shows its host and scanner, and how many places it was seen", async () => {
  renderFindings({})
  const finding = await findingButton("Cross Site Scripting")
  // Each a fact of its own, not one string joined by middle dots.
  expect(within(finding).getByText("example.com")).toBeInTheDocument()
  expect(within(finding).getByText("zap")).toBeInTheDocument()
  expect(within(finding).getByText("142 locations")).toBeInTheDocument()
  const git = await findingButton("Exposed Git configuration")
  expect(within(git).getByText("example.com")).toBeInTheDocument()
  expect(within(git).getByText("nuclei")).toBeInTheDocument()
  expect(within(git).getByText("1 location")).toBeInTheDocument()
})

test("a new finding is marked New, a partial one Partial, and an unknown one Unknown", async () => {
  renderFindings({})
  const finding = await findingButton("Cross Site Scripting")
  expect(within(finding).getByText("New")).toBeInTheDocument()
  expect(within(finding).queryByText("Partial")).not.toBeInTheDocument()
  const tls = await findingButton("BREACH")
  expect(within(tls).getByText("Partial")).toBeInTheDocument()
  expect(within(tls).getByText("Unknown")).toBeInTheDocument()
  expect(within(tls).queryByText("New")).not.toBeInTheDocument()
  const git = await findingButton("Exposed Git configuration")
  expect(within(git).queryByText("New")).not.toBeInTheDocument()
  expect(within(git).queryByText("Unknown")).not.toBeInTheDocument()
})

test("an unknown and a partial finding say why when opened", async () => {
  renderFindings({})
  const user = userEvent.setup()
  await user.click(await findingButton("BREACH"))
  expect(
    await screen.findByText(
      "Unknown: its scanner did not complete in this scan or in the earlier one, so Outrider cannot tell whether it is new.",
    ),
  ).toBeInTheDocument()
  expect(
    screen.getByText(
      "Partial: its scanner stopped before it finished, so this finding may be missing locations.",
    ),
  ).toBeInTheDocument()
})

test("a row opens to its description, solution, references and locations", async () => {
  renderFindings({})
  const user = userEvent.setup()
  const trigger = await findingButton("Cross Site Scripting")
  expect(trigger).toHaveAttribute("aria-expanded", "false")
  expect(screen.queryByText("Encode every value the page echoes.")).not.toBeInTheDocument()
  await user.click(trigger)
  expect(trigger).toHaveAttribute("aria-expanded", "true")
  expect(
    await screen.findByText("The search page echoes its q parameter into the page unencoded."),
  ).toBeInTheDocument()
  expect(screen.getByText("Encode every value the page echoes.")).toBeInTheDocument()
  expect(screen.getByText("zap 40012")).toBeInTheDocument()
  expect(screen.getByText("medium")).toBeInTheDocument()
  expect(screen.getByText("CWE-79")).toBeInTheDocument()
  expect(
    screen.getByRole("link", { name: "https://owasp.org/www-community/attacks/xss/" }),
  ).toHaveAttribute("href", "https://owasp.org/www-community/attacks/xss/")
  expect(screen.getByText("GET https://example.com/search?q=1")).toBeInTheDocument()
  expect(screen.getByText("q")).toBeInTheDocument()
  expect(screen.getByText("<script>alert(1)</script>")).toBeInTheDocument()
  expect(screen.getByText("POST https://example.com/comment")).toBeInTheDocument()
  // 142 locations, 2 of them listed.
  expect(screen.getByText("and 140 more")).toBeInTheDocument()
  await user.click(trigger)
  await waitFor(() =>
    expect(screen.queryByText("Encode every value the page echoes.")).not.toBeInTheDocument(),
  )
})

test("only http and https references are links, the rest are text", async () => {
  renderFindings({})
  const user = userEvent.setup()
  await user.click(await findingButton("Cross Site Scripting"))
  const script = await screen.findByText("javascript:alert(1)")
  expect(script.closest("a")).toBeNull()
  expect(screen.getByText("//files.example.com/share").closest("a")).toBeNull()
  expect(screen.queryByRole("link", { name: "javascript:alert(1)" })).toBeNull()
})

test("a finding seen in no more places than it lists has no count of the rest", async () => {
  renderFindings({})
  const user = userEvent.setup()
  await user.click(await findingButton("Exposed Git configuration"))
  expect(await screen.findByText("GET https://example.com/.git/config")).toBeInTheDocument()
  expect(screen.queryByText(/^and \d+ more$/)).not.toBeInTheDocument()
})

test("the filter shows all but the dismissed by default, and new or dismissed on choice", async () => {
  renderFindings({})
  const user = userEvent.setup()
  await findingButton("BREACH")
  expect(screen.getByRole("radio", { name: "All 3" })).toBeChecked()
  expect(screen.getByRole("radio", { name: "New 1" })).toBeInTheDocument()
  expect(screen.getByRole("radio", { name: "Dismissed 1" })).toBeInTheDocument()
  expect(screen.queryByRole("button", { name: /Missing Content-Security-Policy/ })).toBeNull()

  await user.click(screen.getByRole("radio", { name: "New 1" }))
  await waitFor(() => expect(listedTitles()).toHaveLength(1))
  expect(listedTitles()[0]).toContain("Cross Site Scripting")

  await user.click(screen.getByRole("radio", { name: "Dismissed 1" }))
  await waitFor(() => expect(listedTitles()[0]).toContain("Missing Content-Security-Policy"))
  expect(listedTitles()).toHaveLength(1)
  await user.click(await findingButton("Missing Content-Security-Policy"))
  expect(await screen.findByText("The CDN sets it")).toBeInTheDocument()
})

test("dismissing sends the reason, and the finding moves under Dismissed", async () => {
  let current = view
  const requests = renderFindings({
    [findingsPath]: () => Response.json(current),
    "POST /api/v1/sites/1/dismissals": () => {
      current = {
        ...view,
        findings: view.findings.map((f) =>
          f.id === xss.id
            ? { ...f, dismissed: true, dismissal_reason: "Fixed in the next release" }
            : f,
        ),
        dismissed_count: 2,
      }
      return new Response(null, { status: 204 })
    },
  })
  const user = userEvent.setup()
  await user.click(await findingButton("Cross Site Scripting"))
  expect(
    await screen.findByText(
      "Dismissing hides this finding in every scan of this site and leaves it out of the export.",
    ),
  ).toBeInTheDocument()
  await user.type(
    screen.getByRole("textbox", { name: "Reason (optional)" }),
    "Fixed in the next release",
  )
  await user.click(screen.getByRole("button", { name: "Dismiss" }))

  const notice = await findNotice("Finding dismissed")
  expect(
    within(notice).getByText("Cross Site Scripting (Reflected) is now listed under Dismissed."),
  ).toBeInTheDocument()
  await waitFor(() => expect(notice).toHaveFocus())
  await waitFor(() =>
    expect(screen.queryByRole("button", { name: /Cross Site Scripting/ })).toBeNull(),
  )
  expect(screen.getByRole("radio", { name: "Dismissed 2" })).toBeInTheDocument()

  const sent = writes(requests)
  expect(sent.map((r) => `${r.method} ${r.path}`)).toEqual(["POST /api/v1/sites/1/dismissals"])
  expect(sentBody(sent[0])).toEqual({
    fingerprint: xss.fingerprint,
    reason: "Fixed in the next release",
  })
  expect(new Headers(sent[0]?.init?.headers).get("Content-Type")).toBe("application/json")
})

test("dismissing without a reason sends an empty one", async () => {
  const requests = renderFindings({ "POST /api/v1/sites/1/dismissals": noContent })
  const user = userEvent.setup()
  await user.click(await findingButton("Exposed Git configuration"))
  await user.click(await screen.findByRole("button", { name: "Dismiss" }))
  await findNotice("Finding dismissed")
  expect(sentBody(writes(requests)[0])).toEqual({ fingerprint: exposedGit.fingerprint, reason: "" })
})

test("Undo lifts the dismissal just made, and the finding is back", async () => {
  let current = view
  const dismissed = {
    ...view,
    findings: view.findings.map((f) => (f.id === xss.id ? { ...f, dismissed: true } : f)),
    dismissed_count: 2,
  }
  const requests = renderFindings({
    [findingsPath]: () => Response.json(current),
    "POST /api/v1/sites/1/dismissals": () => {
      current = dismissed
      return new Response(null, { status: 204 })
    },
    [`DELETE /api/v1/sites/1/dismissals/${xss.fingerprint}`]: () => {
      current = view
      return new Response(null, { status: 204 })
    },
  })
  const user = userEvent.setup()
  await user.click(await findingButton("Cross Site Scripting"))
  await user.click(await screen.findByRole("button", { name: "Dismiss" }))
  const notice = await findNotice("Finding dismissed")
  await user.click(within(notice).getByRole("button", { name: "Undo" }))

  const restored = await findNotice("Finding restored")
  expect(
    within(restored).getByText("Cross Site Scripting (Reflected) is back under All."),
  ).toBeInTheDocument()
  await waitFor(() => expect(restored).toHaveFocus())
  expect(await findingButton("Cross Site Scripting")).toBeInTheDocument()
  const sent = writes(requests)
  expect(sent.map((r) => `${r.method} ${r.path}`)).toEqual([
    "POST /api/v1/sites/1/dismissals",
    `DELETE /api/v1/sites/1/dismissals/${xss.fingerprint}`,
  ])
  expect(new Headers(sent[1]?.init?.headers).get("Content-Type")).toBe("application/json")
})

test("a dismissed finding can be restored from under Dismissed", async () => {
  const requests = renderFindings({
    [`DELETE /api/v1/sites/1/dismissals/${noCsp.fingerprint}`]: noContent,
  })
  const user = userEvent.setup()
  await findingButton("BREACH")
  await user.click(screen.getByRole("radio", { name: "Dismissed 1" }))
  await user.click(await findingButton("Missing Content-Security-Policy"))
  await user.click(await screen.findByRole("button", { name: "Restore" }))
  expect(await findNotice("Finding restored")).toBeInTheDocument()
  expect(writes(requests).map((r) => `${r.method} ${r.path}`)).toEqual([
    `DELETE /api/v1/sites/1/dismissals/${noCsp.fingerprint}`,
  ])
})

test("a reason the server refuses shows under the field, and the finding stays", async () => {
  renderFindings({
    "POST /api/v1/sites/1/dismissals": json(
      {
        error: "the dismissal is not valid",
        fields: { reason: "the reason is longer than 500 characters" },
      },
      400,
    ),
  })
  const user = userEvent.setup()
  await user.click(await findingButton("Cross Site Scripting"))
  await user.type(await screen.findByRole("textbox", { name: "Reason (optional)" }), "Too long")
  await user.click(screen.getByRole("button", { name: "Dismiss" }))
  expect(await screen.findByText("the reason is longer than 500 characters")).toBeInTheDocument()
  expect(screen.getByRole("textbox", { name: "Reason (optional)" })).toHaveAttribute(
    "aria-invalid",
    "true",
  )
  expect(screen.queryByText("Finding dismissed")).toBeNull()
  expect(await findingButton("Cross Site Scripting")).toBeInTheDocument()
})

test("a dismissal that fails for another reason says so", async () => {
  renderFindings({
    "POST /api/v1/sites/1/dismissals": json({ error: "no such site", fields: {} }, 404),
  })
  const user = userEvent.setup()
  await user.click(await findingButton("Cross Site Scripting"))
  await user.click(await screen.findByRole("button", { name: "Dismiss" }))
  const alert = await findAlert("Finding not dismissed")
  expect(within(alert).getByText("no such site")).toBeInTheDocument()
})

test("the comparison line links the earlier scan, and a Fixed since section lists what is gone", async () => {
  renderFindings({})
  await findingButton("BREACH")
  expect(screen.getByRole("link", { name: "earlier scan" })).toHaveAttribute("href", "/scans/7")
  expect(screen.getByText(/^Compared with/)).toHaveTextContent(/^Compared with an earlier scan\.$/)
  const fixed = screen.getByRole("region", { name: "Fixed since the earlier scan" })
  expect(within(fixed).getByText("Cookie without HttpOnly")).toBeInTheDocument()
  expect(within(fixed).getByText("Low")).toBeInTheDocument()
  expect(within(fixed).getByText("example.com")).toBeInTheDocument()
  expect(within(fixed).getByText("zap")).toBeInTheDocument()
  expect(within(fixed).getByText("1 location")).toBeInTheDocument()
})

test("a Fixed since section with nothing fixed says so", async () => {
  renderFindings({ [findingsPath]: json({ ...view, fixed: [] }) })
  const fixed = await screen.findByRole("region", { name: "Fixed since the earlier scan" })
  expect(within(fixed).getByText("Nothing fixed since the earlier scan.")).toBeInTheDocument()
})

test("Fixed since names no scanner, even when the page sees some did not complete", async () => {
  // nuclei timed out in this scan, and BREACH is testssl's finding marked
  // unknown. The page still cannot see every scanner that failed in the
  // earlier scan, so it names none.
  renderFindings(
    {},
    {
      ...completed,
      runs: [
        { scanner: "nuclei", state: "timed_out" },
        { scanner: "testssl", state: "completed" },
        { scanner: "zap", state: "completed" },
      ],
    },
  )
  const fixed = await screen.findByRole("region", { name: "Fixed since the earlier scan" })
  expect(
    within(fixed).getByText("Covers scanners that completed in both scans."),
  ).toBeInTheDocument()
  expect(within(fixed).queryByText(/nuclei|testssl/)).toBeNull()
})

test("Fixed since says it covers scanners that completed in both scans", async () => {
  renderFindings(
    {
      [findingsPath]: json({
        ...view,
        findings: [exposedGit, xss, { ...breach, partial: false, unknown: false }, noCsp],
      }),
    },
    { ...completed, runs: completed.runs.map((run) => ({ ...run, state: "completed" })) },
  )
  const fixed = await screen.findByRole("region", { name: "Fixed since the earlier scan" })
  expect(
    within(fixed).getByText("Covers scanners that completed in both scans."),
  ).toBeInTheDocument()
})

test("with no baseline the comparison line says so, and there is no Fixed since section", async () => {
  renderFindings({
    [findingsPath]: json({
      has_baseline: false,
      findings: [{ ...xss, new: false }, breach],
      fixed: [],
      dismissed_count: 0,
      coverage_warning: false,
    }),
  })
  expect(await screen.findByText("No earlier scan to compare with.")).toBeInTheDocument()
  expect(screen.queryByRole("region", { name: /Fixed since/ })).toBeNull()
  const user = userEvent.setup()
  await user.click(screen.getByRole("radio", { name: "New 0" }))
  expect(
    await screen.findByText("No finding is marked new without an earlier scan to compare with."),
  ).toBeInTheDocument()
})

test("the findings show a skeleton while they load, as sheet rows rather than a card", async () => {
  renderFindings({ [findingsPath]: pending })
  const skeleton = await screen.findByRole("status", { name: "Loading findings" })
  expect(skeleton.closest('[data-slot="card"]')).toBeNull()
})

test("findings that cannot be loaded say so, and Retry loads them again", async () => {
  let answer: Handler = json({ error: "internal error", fields: {} }, 500)
  renderFindings({ [findingsPath]: (init) => answer(init) })
  const user = userEvent.setup()
  const alert = await findAlert("Findings could not be loaded")
  expect(
    within(alert).getByText(
      "Outrider failed on this request. Check its log for the cause, then retry.",
    ),
  ).toBeInTheDocument()
  answer = json(view)
  await user.click(screen.getByRole("button", { name: "Retry" }))
  expect(await findingButton("BREACH")).toBeInTheDocument()
})

test("a scan without findings says so", async () => {
  renderFindings({
    [findingsPath]: json(noFindings),
  })
  const empty = await screen.findByText("No findings in this scan.")
  expect(empty.closest('[data-slot="card"]')).toBeNull()
})

test("a scan still running without findings says when they come", async () => {
  renderFindings(
    { [findingsPath]: json(noFindings) },
    { ...completed, status: "running", runs: [{ scanner: "zap", state: "running" }] },
  )
  expect(
    await screen.findByText("No findings yet. Each scanner's findings show here when it ends."),
  ).toBeInTheDocument()
})

const blockedReason = "zap met a challenge or a wall status in 74% of its 1200 answers."

// The server sets the warning on a scan of any status, while it still runs too.
test.each<[string, Scan]>([
  ["completed", completed],
  ["running", { ...completed, status: "running", runs: [{ scanner: "zap", state: "running" }] }],
])("an empty list of a blocked scan never reads clean (%s)", async (_, scan) => {
  renderFindings(
    { [findingsPath]: json(noFindings) },
    { ...scan, blocked_warning: true, blocked_reason: blockedReason },
  )
  expect(
    await screen.findByText(
      "No findings, but this scan was blocked or could not reach the site, so this is not a clean result.",
    ),
  ).toBeInTheDocument()
  expect(screen.queryByText(/^No findings (in this scan|yet)/)).not.toBeInTheDocument()
})

// R22: a scan that could not reach all of the site, as an http:// site that
// went down leaves, may have no findings only because of that, so its empty
// list never reads clean either. A scan with both warnings keeps the blocked
// wording.
test("an empty list of a cut-short scan never reads clean", async () => {
  renderFindings({ [findingsPath]: json({ ...noFindings, coverage_warning: true }) })
  expect(
    await screen.findByText(
      "No findings, but this scan could not reach all of the site, so this is not a clean result.",
    ),
  ).toBeInTheDocument()
  expect(screen.queryByText(/^No findings (in this scan|yet)/)).not.toBeInTheDocument()
})

test("an empty list of a scan both blocked and cut short keeps the blocked wording", async () => {
  renderFindings(
    { [findingsPath]: json({ ...noFindings, coverage_warning: true }) },
    { ...completed, blocked_warning: true, blocked_reason: blockedReason },
  )
  expect(
    await screen.findByText(
      "No findings, but this scan was blocked or could not reach the site, so this is not a clean result.",
    ),
  ).toBeInTheDocument()
})

// A finding a blocked scan did not see may only have been behind the block,
// so the section claims no fixes.
test("a blocked scan heads what it no longer finds Not found this time, with the caveat", async () => {
  renderFindings({}, { ...completed, blocked_warning: true, blocked_reason: blockedReason })
  const section = await screen.findByRole("region", { name: "Not found this time" })
  const caveat = within(section).getByText(
    "This scan was blocked or could not reach the site, so these may still be there.",
  )
  // Not a muted aside under the heading.
  expect(caveat).not.toHaveClass("text-muted-foreground")
  expect(caveat).toHaveClass("text-foreground")
  expect(within(section).getByText("Cookie without HttpOnly")).toBeInTheDocument()
  expect(screen.queryByRole("region", { name: /Fixed/ })).not.toBeInTheDocument()
  expect(screen.queryByText(/[Ff]ixed/)).not.toBeInTheDocument()
})

// The server compares only scanners that completed in both scans, so the
// empty list claims no more than that, and the caveat about what the list
// holds has nothing to stand over.
test("a blocked scan that misses nothing the earlier scan found says so without a fix", async () => {
  renderFindings(
    { [findingsPath]: json({ ...view, fixed: [] }) },
    { ...completed, blocked_warning: true, blocked_reason: blockedReason },
  )
  const section = await screen.findByRole("region", { name: "Not found this time" })
  expect(
    within(section).getByText("Covers scanners that completed in both scans."),
  ).toBeInTheDocument()
  expect(
    within(section).getByText(
      "Those scanners found again everything they found in the earlier scan.",
    ),
  ).toBeInTheDocument()
  expect(within(section).queryByText(/so these may still be there/)).not.toBeInTheDocument()
  expect(within(section).queryByText(/Everything the earlier scan found/)).not.toBeInTheDocument()
})

// R21: a scan that could not reach all of the site, as an http:// site that
// went down leaves, may only have missed what it no longer finds, so the
// section claims no fixes for it either.
test("a cut-short scan heads what it no longer finds Not found this time, with its caveat", async () => {
  renderFindings({ [findingsPath]: json({ ...view, coverage_warning: true }) })
  const section = await screen.findByRole("region", { name: "Not found this time" })
  const caveat = within(section).getByText(
    "This scan could not reach all of the site, so these may still be there.",
  )
  expect(caveat).not.toHaveClass("text-muted-foreground")
  expect(caveat).toHaveClass("text-foreground")
  expect(within(section).getByText("Cookie without HttpOnly")).toBeInTheDocument()
  expect(screen.queryByRole("region", { name: /Fixed/ })).not.toBeInTheDocument()
})

test("a cut-short scan that misses nothing the earlier scan found says so without a fix", async () => {
  renderFindings({ [findingsPath]: json({ ...view, fixed: [], coverage_warning: true }) })
  const section = await screen.findByRole("region", { name: "Not found this time" })
  expect(
    within(section).getByText(
      "Those scanners found again everything they found in the earlier scan.",
    ),
  ).toBeInTheDocument()
  expect(within(section).queryByText(/so these may still be there/)).not.toBeInTheDocument()
})

test("Fixed since says nothing of blocks for a scan the site did not block", async () => {
  renderFindings({})
  const fixed = await screen.findByRole("region", { name: "Fixed since the earlier scan" })
  expect(within(fixed).queryByText(/blocked/)).not.toBeInTheDocument()
})

// "No new findings" alone reads as a clean result.
test("the New filter of a blocked scan with none new never reads clean", async () => {
  renderFindings(
    { [findingsPath]: json({ ...view, findings: [exposedGit, breach] }) },
    { ...completed, blocked_warning: true, blocked_reason: blockedReason },
  )
  const user = userEvent.setup()
  await findingButton("BREACH")
  await user.click(screen.getByRole("radio", { name: "New 0" }))
  expect(
    await screen.findByText(
      "No new findings since the earlier scan, but this scan was blocked or could not reach the site, so this is not a clean result.",
    ),
  ).toBeInTheDocument()
  expect(screen.queryByText("No new findings since the earlier scan.")).not.toBeInTheDocument()
})

test("the New filter of a cut-short scan with none new never reads clean", async () => {
  renderFindings({
    [findingsPath]: json({ ...view, findings: [exposedGit, breach], coverage_warning: true }),
  })
  const user = userEvent.setup()
  await findingButton("BREACH")
  await user.click(screen.getByRole("radio", { name: "New 0" }))
  expect(
    await screen.findByText(
      "No new findings since the earlier scan, but this scan could not reach all of the site, so this is not a clean result.",
    ),
  ).toBeInTheDocument()
  expect(screen.queryByText("No new findings since the earlier scan.")).not.toBeInTheDocument()
})

test("a scan whose every finding is dismissed says where they are", async () => {
  renderFindings({ [findingsPath]: json({ ...view, findings: [noCsp], dismissed_count: 1 }) })
  expect(
    await screen.findByText("Every finding is dismissed. Choose Dismissed to list them."),
  ).toBeInTheDocument()
})

test("a refetch that fails keeps the findings under a warning, and Retry reads them again", async () => {
  let answer: Handler = json(view)
  renderFindings({ [findingsPath]: (init) => answer(init) })
  const user = userEvent.setup()
  await findingButton("BREACH")
  answer = json({ error: "internal error", fields: {} }, 500)
  // The owner comes back to the tab, which reads the stale findings again.
  window.dispatchEvent(new Event("visibilitychange"))
  const warning = await findAlert("Findings could not be refreshed")
  expect(
    within(warning).getByText(
      "Outrider failed on this request. Check its log for the cause, then retry.",
    ),
  ).toBeInTheDocument()
  expect(screen.getByRole("button", { name: /BREACH/ })).toBeInTheDocument()
  answer = json(view)
  await user.click(screen.getByRole("button", { name: "Retry" }))
  await waitFor(() => expect(screen.queryByText("Findings could not be refreshed")).toBeNull())
})

test("an Undo that fails says the finding was not restored, and keeps Undo", async () => {
  renderFindings({
    "POST /api/v1/sites/1/dismissals": noContent,
    [`DELETE /api/v1/sites/1/dismissals/${xss.fingerprint}`]: json(
      { error: "internal error", fields: {} },
      500,
    ),
  })
  const user = userEvent.setup()
  await user.click(await findingButton("Cross Site Scripting"))
  await user.click(await screen.findByRole("button", { name: "Dismiss" }))
  const notice = await findNotice("Finding dismissed")
  await user.click(within(notice).getByRole("button", { name: "Undo" }))
  const refused = await findAlert("Finding not restored")
  expect(
    within(refused).getByText(
      "Outrider failed on this request. Check its log for the cause, then retry.",
    ),
  ).toBeInTheDocument()
  expect(within(notice).getByRole("button", { name: "Undo" })).toBeInTheDocument()
})

test("a Restore that fails says the finding was not restored", async () => {
  renderFindings({
    [`DELETE /api/v1/sites/1/dismissals/${noCsp.fingerprint}`]: json(
      { error: "no such site", fields: {} },
      404,
    ),
  })
  const user = userEvent.setup()
  await findingButton("BREACH")
  await user.click(screen.getByRole("radio", { name: "Dismissed 1" }))
  await user.click(await findingButton("Missing Content-Security-Policy"))
  await user.click(await screen.findByRole("button", { name: "Restore" }))
  const refused = await findAlert("Finding not restored")
  expect(within(refused).getByText("no such site")).toBeInTheDocument()
  expect(
    screen.getByRole("button", { name: /Missing Content-Security-Policy/ }),
  ).toBeInTheDocument()
})

test("a filter with nothing in it says so", async () => {
  renderFindings({
    [findingsPath]: json({ ...view, findings: [exposedGit, breach], dismissed_count: 0 }),
  })
  const user = userEvent.setup()
  await findingButton("BREACH")
  await user.click(screen.getByRole("radio", { name: "New 0" }))
  expect(await screen.findByText("No new findings since the earlier scan.")).toBeInTheDocument()
  await user.click(screen.getByRole("radio", { name: "Dismissed 0" }))
  expect(
    await screen.findByText("No dismissed findings. Open a finding to dismiss it."),
  ).toBeInTheDocument()
})

test("the findings are read again when a scanner's run ends, and not otherwise", async () => {
  const running: Scan = {
    ...completed,
    status: "running",
    runs: [
      { scanner: "nuclei", state: "running" },
      { scanner: "zap", state: "completed" },
    ],
  }
  vi.useFakeTimers({ shouldAdvanceTime: true })
  const [scan, setScan] = createSignal(running)
  const requests = stubApi({ [findingsPath]: json(view) })
  mount(scan)
  const reads = () => requests.filter((r) => r.path === "/api/v1/scans/9/findings").length
  const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime })
  await user.click(await findingButton("BREACH"))
  expect(reads()).toBe(1)
  // A poll that brings the same runs, as a new object, then a long wait.
  setScan({ ...running, runs: running.runs.map((run) => ({ ...run })) })
  await vi.advanceTimersByTimeAsync(30_000)
  expect(reads()).toBe(1)
  setScan({
    ...running,
    runs: [
      { scanner: "nuclei", state: "completed" },
      { scanner: "zap", state: "completed" },
    ],
  })
  await waitFor(() => expect(reads()).toBe(2))
  // The list, and the row open in it, stay while it is read again.
  expect(screen.getByRole("button", { name: /BREACH/ })).toHaveAttribute("aria-expanded", "true")
})

test("another scan's findings never stand in while a scan's own load", async () => {
  const [scan, setScan] = createSignal(completed)
  stubApi({ [findingsPath]: json(view), "GET /api/v1/scans/10/findings": pending })
  mount(scan)
  await findingButton("BREACH")
  setScan({ ...completed, id: 10 })
  expect(await screen.findByRole("status", { name: "Loading findings" })).toBeInTheDocument()
  expect(screen.queryByRole("button", { name: /BREACH/ })).toBeNull()
})

test("a read that fails after a run ends keeps the scan's last findings under a warning", async () => {
  const running: Scan = {
    ...completed,
    status: "running",
    runs: [
      { scanner: "nuclei", state: "running" },
      { scanner: "zap", state: "completed" },
    ],
  }
  const [scan, setScan] = createSignal(running)
  let answer: Handler = json(view)
  stubApi({ [findingsPath]: (init) => answer(init) })
  mount(scan)
  const user = userEvent.setup()
  await user.click(await findingButton("BREACH"))
  answer = json({ error: "internal error", fields: {} }, 500)
  setScan({
    ...running,
    runs: [
      { scanner: "nuclei", state: "completed" },
      { scanner: "zap", state: "completed" },
    ],
  })
  expect(await findAlert("Findings could not be refreshed")).toBeInTheDocument()
  expect(screen.queryByText("Findings could not be loaded")).toBeNull()
  expect(screen.getByRole("button", { name: /BREACH/ })).toHaveAttribute("aria-expanded", "true")
  expect(screen.getByRole("region", { name: "Fixed since the earlier scan" })).toBeInTheDocument()
  answer = json(view)
  await user.click(screen.getByRole("button", { name: "Retry" }))
  await waitFor(() => expect(screen.queryByText("Findings could not be refreshed")).toBeNull())
  expect(screen.getByRole("button", { name: /BREACH/ })).toHaveAttribute("aria-expanded", "true")
})
