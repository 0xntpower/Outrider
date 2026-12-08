import { render, screen, waitFor, within } from "@solidjs/testing-library"
import { QueryClient } from "@tanstack/solid-query"
import userEvent from "@testing-library/user-event"
import { expect, test, vi } from "vitest"
import { App } from "~/App"
import { type Handler, json, type SentRequest, sentBody, stubApi } from "~/test/api"
import { expectTrail } from "~/test/trail"

const example = {
  id: 1,
  name: "Example",
  urls: ["https://example.com/", "https://www.example.com/login"],
  hosts: ["example.com", "www.example.com"],
  created_at: "2026-12-01T10:00:00Z",
}

const started = {
  id: 21,
  site_id: 1,
  level: "safe",
  route: "direct",
  has_session: false,
  urls: example.urls,
  hosts: example.hosts,
  status: "queued",
  blocked_warning: false,
  blocked_reason: "",
  queued_at: "2026-12-03T10:00:00Z",
  runs: [
    { scanner: "nuclei", state: "pending" },
    { scanner: "testssl", state: "pending" },
    { scanner: "zap", state: "pending" },
  ],
}

const view = (scan: typeof started) => ({
  ...scan,
  refusals: [],
  other_hosts: [],
  third_party: [],
  coverage_warning: false,
  certificate_changed: false,
  exits: [],
})

function openNewScan(routes: Record<string, Handler>): SentRequest[] {
  const requests = stubApi({
    "GET /api/v1/sites/1": json(example),
    "GET /api/v1/sites/1/scans": json([]),
    "GET /api/v1/scans/21": json(view(started)),
    ...routes,
  })
  history.pushState(null, "", "/sites/1/scans/new")
  render(() => <App />)
  return requests
}

const starts = (requests: SentRequest[]) =>
  requests.filter((r) => r.method === "POST" && r.path === "/api/v1/sites/1/scans")

/** The QueryClient the app mounted, which mount, a spy on its prototype's
 *  mount, saw. */
function mountedClient(mount: { mock: { contexts: unknown[] } }): QueryClient {
  const client = mount.mock.contexts[0]
  if (!(client instanceof QueryClient)) throw new Error("no QueryClient was mounted")
  return client
}

/** Everything the query client's two caches hold, as text. */
function cached(client: QueryClient): string {
  const queries = client.getQueryCache().getAll()
  const mutations = client.getMutationCache().getAll()
  return JSON.stringify([
    queries.map((q) => [q.queryKey, q.state.data]),
    mutations.map((m) => [m.options.mutationKey, m.state]),
  ])
}

// Safe is described by what it runs, not by a promise: nuclei's tags are
// upstream's, and a template that sends an exploit without the intrusive tag
// runs at Safe. Both levels name the wordlist, whose guessed paths a site's
// firewall can read as an attack.
test("each level says what it runs", async () => {
  openNewScan({})
  const safe = await screen.findByRole("radio", { name: "Safe" })
  expect(safe).toHaveAccessibleDescription(
    "Crawling, passive checks, the nuclei templates not tagged intrusive, the TLS setup, and common paths guessed from a wordlist.",
  )
  expect(screen.getByRole("radio", { name: "Attack" })).toHaveAccessibleDescription(
    "Everything in Safe, plus attack payloads such as injection and XSS, and a larger wordlist that also searches each directory it finds.",
  )
})

// Through Tor feroxbuster keeps Safe's wordlist at Attack too (R21), so the
// Attack level promises the larger one only on the direct route.
test("the Attack level says what feroxbuster takes through Tor", async () => {
  openNewScan({})
  const user = userEvent.setup()
  const attack = await screen.findByRole("radio", { name: "Attack" })
  await user.click(screen.getByRole("radio", { name: "Through Tor" }))
  expect(attack).toHaveAccessibleDescription(
    "Everything in Safe, plus attack payloads such as injection and XSS. Through Tor, feroxbuster keeps Safe's wordlist and searches each directory it finds.",
  )
  await user.click(screen.getByRole("radio", { name: "Direct" }))
  expect(attack).toHaveAccessibleDescription(
    "Everything in Safe, plus attack payloads such as injection and XSS, and a larger wordlist that also searches each directory it finds.",
  )
})

test("a new scan is Safe unless Attack is chosen, and opens the scan page", async () => {
  const requests = openNewScan({ "POST /api/v1/sites/1/scans": json(started, 201) })
  const user = userEvent.setup()
  expect(await screen.findByRole("heading", { level: 1, name: "Start a scan" })).toBeInTheDocument()
  expect(screen.getByRole("radio", { name: "Safe" })).toBeChecked()
  expect(screen.getByRole("radio", { name: "Attack" })).not.toBeChecked()
  expect(screen.queryByRole("checkbox")).not.toBeInTheDocument()
  await user.click(screen.getByRole("button", { name: "Start scan" }))
  expect(await screen.findByRole("heading", { level: 1, name: "Safe scan" })).toBeInTheDocument()
  expect(location.pathname).toBe("/scans/21")
  expect(starts(requests)).toHaveLength(1)
  expect(sentBody(starts(requests)[0])).toEqual({
    level: "safe",
    route: "direct",
    confirm_attack: false,
    headers: [],
  })
})

test("choosing Attack says what it does to the site and asks for the owner's agreement", async () => {
  const attack = { ...started, level: "attack" }
  const requests = openNewScan({
    "POST /api/v1/sites/1/scans": json(attack, 201),
    "GET /api/v1/scans/21": json(view(attack)),
  })
  const user = userEvent.setup()
  await user.click(await screen.findByRole("radio", { name: "Attack" }))
  expect(screen.getByRole("radio", { name: "Attack" })).toBeChecked()
  expect(
    screen.getByText(
      "It submits the site's forms with attack payloads, so it can send email and create records such as accounts or orders.",
    ),
  ).toBeInTheDocument()
  const agreed = screen.getByRole("checkbox", {
    name: "The site's owner agreed to this attack scan",
  })
  expect(agreed).not.toBeChecked()
  await user.click(agreed)
  expect(agreed).toBeChecked()
  await user.click(screen.getByRole("button", { name: "Start scan" }))
  expect(await screen.findByRole("heading", { level: 1, name: "Attack scan" })).toBeInTheDocument()
  expect(sentBody(starts(requests)[0])).toEqual({
    level: "attack",
    route: "direct",
    confirm_attack: true,
    headers: [],
  })
})

test("going back to Safe hides the attack warning and sends no agreement", async () => {
  const requests = openNewScan({ "POST /api/v1/sites/1/scans": json(started, 201) })
  const user = userEvent.setup()
  await user.click(await screen.findByRole("radio", { name: "Attack" }))
  await user.click(
    screen.getByRole("checkbox", { name: "The site's owner agreed to this attack scan" }),
  )
  await user.click(screen.getByRole("radio", { name: "Safe" }))
  expect(screen.queryByRole("checkbox")).not.toBeInTheDocument()
  await user.click(screen.getByRole("button", { name: "Start scan" }))
  await screen.findByRole("heading", { level: 1, name: "Safe scan" })
  expect(sentBody(starts(requests)[0])).toEqual({
    level: "safe",
    route: "direct",
    confirm_attack: false,
    headers: [],
  })
})

test("an attack scan the owner did not confirm shows the server's refusal", async () => {
  const refusal =
    "An attack scan submits forms with attack payloads, which can send mail and create records on the site. Confirm the attack to start it."
  const requests = openNewScan({
    "POST /api/v1/sites/1/scans": json({ error: refusal, fields: {} }, 400),
  })
  const user = userEvent.setup()
  await user.click(await screen.findByRole("radio", { name: "Attack" }))
  await user.click(screen.getByRole("button", { name: "Start scan" }))
  expect(await screen.findByText(refusal)).toBeInTheDocument()
  expect(screen.getByText("Scan not started")).toBeInTheDocument()
  expect(sentBody(starts(requests)[0])).toEqual({
    level: "attack",
    route: "direct",
    confirm_attack: false,
    headers: [],
  })
  expect(location.pathname).toBe("/sites/1/scans/new")
})

const torWarning =
  "Through Tor a scan takes hours, and many sites block or challenge Tor, which Outrider will report."

const torSession =
  "A scan through Tor takes no session. A Tor exit could read it, and it names your account."

/** The line that says a site seeing scans of both routes can link them,
 *  for a site whose other scans are direct or through Tor. */
const linkable = {
  direct:
    "This site has direct scans. A site that sees both can link them to this one by their pattern.",
  tor: "This site has scans through Tor. A site that sees both can link them to this one by their pattern.",
}

test("Direct is chosen by default and sends route direct", async () => {
  const requests = openNewScan({ "POST /api/v1/sites/1/scans": json(started, 201) })
  const user = userEvent.setup()
  const route = await screen.findByRole("radiogroup", { name: "Route" })
  const direct = within(route).getByRole("radio", { name: "Direct" })
  const tor = within(route).getByRole("radio", { name: "Through Tor" })
  expect(direct).toBeChecked()
  expect(tor).not.toBeChecked()
  expect(direct).toHaveAccessibleDescription("From this server's own address.")
  expect(tor).toHaveAccessibleDescription(
    "From Tor exits, so the site never sees this server's address. The site sees a Tor exit and can tell a scanner from a person.",
  )
  expect(screen.queryByText(torWarning)).not.toBeInTheDocument()
  await user.click(screen.getByRole("button", { name: "Start scan" }))
  await screen.findByRole("heading", { level: 1, name: "Safe scan" })
  expect(sentBody(starts(requests)[0])).toEqual({
    level: "safe",
    route: "direct",
    confirm_attack: false,
    headers: [],
  })
})

test("Through Tor shows the warning", async () => {
  openNewScan({})
  const user = userEvent.setup()
  await user.click(await screen.findByRole("radio", { name: "Through Tor" }))
  expect(screen.getByRole("radio", { name: "Through Tor" })).toBeChecked()
  // One warning, word for word.
  expect(screen.getByRole("alert").textContent).toBe(torWarning)
  await user.click(screen.getByRole("radio", { name: "Direct" }))
  expect(screen.queryByText(torWarning)).not.toBeInTheDocument()
})

test("Through Tor disables the session field and says why", async () => {
  openNewScan({})
  const user = userEvent.setup()
  const session = await screen.findByRole("textbox", { name: "Session (optional)" })
  expect(session).toBeEnabled()
  await user.click(screen.getByRole("radio", { name: "Through Tor" }))
  expect(session).toBeDisabled()
  expect(session).toHaveAccessibleDescription(torSession)
  await user.click(screen.getByRole("radio", { name: "Direct" }))
  expect(session).toBeEnabled()
  expect(session).toHaveAccessibleDescription(expect.stringContaining("HTTPS only"))
})

test("sends no session through Tor even when one was typed", async () => {
  const tor = { ...started, route: "tor" }
  const requests = openNewScan({
    "POST /api/v1/sites/1/scans": json(tor, 201),
    "GET /api/v1/scans/21": json(view(tor)),
  })
  const user = userEvent.setup()
  const session = await screen.findByRole("textbox", { name: "Session (optional)" })
  // A line without a colon too, which Direct would refuse before sending.
  await user.type(session, "Cookie: secretvalue{Enter}notaheader")
  await user.click(screen.getByRole("radio", { name: "Through Tor" }))
  // The field keeps what was typed, for a change back to Direct.
  expect(session).toHaveValue("Cookie: secretvalue\nnotaheader")
  expect(session).not.toHaveAccessibleDescription(expect.stringContaining("no colon"))
  await user.click(screen.getByRole("button", { name: "Start scan" }))
  await screen.findByRole("heading", { level: 1, name: "Safe scan" })
  expect(starts(requests)).toHaveLength(1)
  expect(sentBody(starts(requests)[0])).toEqual({
    level: "safe",
    route: "tor",
    confirm_attack: false,
    headers: [],
  })
})

test("Through Tor is offered at Attack too", async () => {
  const attack = { ...started, level: "attack", route: "tor" }
  const requests = openNewScan({
    "POST /api/v1/sites/1/scans": json(attack, 201),
    "GET /api/v1/scans/21": json(view(attack)),
  })
  const user = userEvent.setup()
  await user.click(await screen.findByRole("radio", { name: "Attack" }))
  await user.click(
    screen.getByRole("checkbox", { name: "The site's owner agreed to this attack scan" }),
  )
  await user.click(screen.getByRole("radio", { name: "Through Tor" }))
  expect(screen.getByText(torWarning)).toBeInTheDocument()
  await user.click(screen.getByRole("button", { name: "Start scan" }))
  await screen.findByRole("heading", { level: 1, name: "Attack scan" })
  expect(sentBody(starts(requests)[0])).toEqual({
    level: "attack",
    route: "tor",
    confirm_attack: true,
    headers: [],
  })
})

test.each([
  ["direct", "Through Tor"],
  ["tor", "Direct"],
] as const)(
  "says the routes can be linked when the site has scans of the other route (%s scans, %s chosen)",
  async (other, choice) => {
    openNewScan({
      "GET /api/v1/sites/1/scans": json([{ ...started, id: 5, route: other, status: "completed" }]),
    })
    const user = userEvent.setup()
    await user.click(await screen.findByRole("radio", { name: choice }))
    expect(await screen.findByText(linkable[other])).toBeInTheDocument()
    // The route's group carries it, so a screen reader reads it with the
    // choice it is about.
    expect(screen.getByRole("radiogroup", { name: "Route" })).toHaveAccessibleDescription(
      linkable[other],
    )
  },
)

// A screen reader reads a live region's change wherever focus is, and only a
// region already in the page, so the line's region is there before it is.
test("announces the line about linking routes when it appears", async () => {
  openNewScan({
    "GET /api/v1/sites/1/scans": json([
      { ...started, id: 5, route: "direct", status: "completed" },
    ]),
  })
  const user = userEvent.setup()
  const group = await screen.findByRole("radiogroup", { name: "Route" })
  const region = group.nextElementSibling
  if (region === null) throw new Error("the route group has nothing after it")
  expect(region).toHaveAttribute("aria-live", "polite")
  expect(region).toBeEmptyDOMElement()
  await user.click(screen.getByRole("radio", { name: "Through Tor" }))
  expect(await screen.findByText(linkable.direct)).toBeInTheDocument()
  expect(region).toHaveTextContent(linkable.direct)
  expect(group.nextElementSibling).toBe(region)
})

// A failed background read keeps the scans the form already read.
test("keeps saying the routes can be linked when a read of the scans fails", async () => {
  vi.useFakeTimers({ shouldAdvanceTime: true })
  let scans: Handler = json([{ ...started, id: 5, route: "tor", status: "completed" }])
  const requests = openNewScan({ "GET /api/v1/sites/1/scans": (init) => scans(init) })
  expect(await screen.findByText(linkable.tor)).toBeInTheDocument()
  scans = json({ error: "internal error", fields: {} }, 500)
  // The owner comes back to the tab, which reads the stale scans again, then
  // the query's three retries.
  window.dispatchEvent(new Event("visibilitychange"))
  await vi.advanceTimersByTimeAsync(10_000)
  await waitFor(() =>
    expect(
      requests.filter((r) => r.path === "/api/v1/sites/1/scans").length,
    ).toBeGreaterThanOrEqual(4),
  )
  expect(screen.getByText(linkable.tor)).toBeInTheDocument()
  expect(screen.queryByText(/earlier scans/)).not.toBeInTheDocument()
})

test.each([
  ["direct", "Direct", "Through Tor"],
  ["tor", "Through Tor", "Direct"],
] as const)(
  "says nothing of linking when every scan has the chosen route (%s scans, %s chosen)",
  async (route, choice, other) => {
    openNewScan({
      "GET /api/v1/sites/1/scans": json([
        { ...started, id: 5, route, status: "completed" },
        { ...started, id: 4, route, status: "failed" },
      ]),
    })
    const user = userEvent.setup()
    // The other route names the scans once they have loaded, so the silence
    // that follows is not the list still loading.
    await user.click(await screen.findByRole("radio", { name: other }))
    expect(await screen.findByText(linkable[route])).toBeInTheDocument()
    await user.click(screen.getByRole("radio", { name: choice }))
    expect(screen.queryByText(/can link them/)).not.toBeInTheDocument()
  },
)

// The scans only decide the line about linking routes, so a failed read is a
// quiet line with its Retry, not an alert over the form.
test("says the site's earlier scans could not be checked, Retry reads them, and a scan still starts", async () => {
  let scans: Handler = json({ error: "no such site", fields: {} }, 404)
  const requests = openNewScan({
    "GET /api/v1/sites/1/scans": (init) => scans(init),
    "POST /api/v1/sites/1/scans": json(started, 201),
  })
  const user = userEvent.setup()
  const line = await screen.findByText("Could not check this site's earlier scans.")
  expect(line.closest("[role=alert]")).toBeNull()
  expect(screen.queryByRole("alert")).not.toBeInTheDocument()
  scans = json([{ ...started, id: 5, route: "tor", status: "completed" }])
  await user.click(screen.getByRole("button", { name: "Retry" }))
  expect(await screen.findByText(linkable.tor)).toBeInTheDocument()
  expect(screen.queryByText("Could not check this site's earlier scans.")).not.toBeInTheDocument()
  await user.click(screen.getByRole("button", { name: "Start scan" }))
  await screen.findByRole("heading", { level: 1, name: "Safe scan" })
  expect(starts(requests)).toHaveLength(1)
})

const torNotReady =
  "Tor is not ready, so a scan through it cannot start. Tor connects to the Tor network when Outrider starts, which takes a few minutes. Try again then, or scan directly."

// The refusal says to scan directly, and once the owner does, it is about a
// start that is no longer on the form.
test("a Tor refusal shows under Scan not started and goes when the route changes", async () => {
  const requests = openNewScan({
    "POST /api/v1/sites/1/scans": json({ error: torNotReady, fields: {} }, 400),
  })
  const user = userEvent.setup()
  await user.click(await screen.findByRole("radio", { name: "Through Tor" }))
  await user.click(screen.getByRole("button", { name: "Start scan" }))
  const title = await screen.findByText("Scan not started")
  expect(title.closest("[role=alert]")).toHaveTextContent(torNotReady)
  expect(sentBody(starts(requests)[0])).toEqual({
    level: "safe",
    route: "tor",
    confirm_attack: false,
    headers: [],
  })
  await user.click(screen.getByRole("radio", { name: "Direct" }))
  expect(screen.queryByText("Scan not started")).not.toBeInTheDocument()
  expect(screen.queryByText(torNotReady)).not.toBeInTheDocument()
})

test("a session typed before Through Tor is sent once Direct is chosen again", async () => {
  const withSession = { ...started, has_session: true }
  const requests = openNewScan({
    "POST /api/v1/sites/1/scans": json(withSession, 201),
    "GET /api/v1/scans/21": json(view(withSession)),
  })
  const user = userEvent.setup()
  const session = await screen.findByRole("textbox", { name: "Session (optional)" })
  await user.type(session, "Cookie: id=abc")
  await user.click(screen.getByRole("radio", { name: "Through Tor" }))
  await user.click(screen.getByRole("radio", { name: "Direct" }))
  expect(session).toBeEnabled()
  await user.click(screen.getByRole("button", { name: "Start scan" }))
  await screen.findByRole("heading", { level: 1, name: "Safe scan" })
  expect(sentBody(starts(requests)[0])).toEqual({
    level: "safe",
    route: "direct",
    confirm_attack: false,
    headers: [{ name: "Cookie", value: "id=abc" }],
  })
})

test("the session takes Name: value lines and says a scan with one runs over HTTPS only", async () => {
  const withSession = { ...started, has_session: true }
  const requests = openNewScan({
    "POST /api/v1/sites/1/scans": json(withSession, 201),
    "GET /api/v1/scans/21": json(view(withSession)),
  })
  const user = userEvent.setup()
  const session = await screen.findByRole("textbox", { name: "Session (optional)" })
  expect(session).toHaveAccessibleDescription(expect.stringContaining("one Name: value per line"))
  expect(session).toHaveAccessibleDescription(expect.stringContaining("no name twice"))
  expect(session).toHaveAccessibleDescription(expect.stringContaining("no # in a value"))
  expect(session).toHaveAccessibleDescription(expect.stringContaining("HTTPS only"))
  await user.type(
    session,
    "Cookie: id=abc{Enter}{Enter}  Authorization :  Bearer token:with:colons  {Enter}",
  )
  await user.click(screen.getByRole("button", { name: "Start scan" }))
  await screen.findByRole("heading", { level: 1, name: "Safe scan" })
  // Blank lines are not sent, a value keeps every colon after the first,
  // and both sides of each line are trimmed.
  expect(sentBody(starts(requests)[0])).toEqual({
    level: "safe",
    route: "direct",
    confirm_attack: false,
    headers: [
      { name: "Cookie", value: "id=abc" },
      { name: "Authorization", value: "Bearer token:with:colons" },
    ],
  })
})

test("a session never leaves the form for the address, storage or the query client", async () => {
  const mount = vi.spyOn(QueryClient.prototype, "mount")
  const withSession = { ...started, has_session: true }
  openNewScan({
    "POST /api/v1/sites/1/scans": json(withSession, 201),
    "GET /api/v1/scans/21": json(view(withSession)),
  })
  const user = userEvent.setup()
  const session = await screen.findByRole("textbox", { name: "Session (optional)" })
  // Some browsers send typed text to a spelling service, and a password
  // manager offers to keep what a field held.
  expect(session).toHaveAttribute("autocomplete", "off")
  expect(session).toHaveAttribute("spellcheck", "false")
  expect(session).toHaveAttribute("autocapitalize", "off")
  // A field without a name is never part of a native form submission.
  expect(session).not.toHaveAttribute("name")
  await user.type(session, "Cookie: secretvalue")
  await user.click(screen.getByRole("button", { name: "Start scan" }))
  await screen.findByRole("heading", { level: 1, name: "Safe scan" })
  expect(location.href).not.toContain("secretvalue")
  expect(localStorage.length).toBe(0)
  expect(sessionStorage.length).toBe(0)
  expect(document.body.textContent).not.toContain("secretvalue")
  expect(cached(mountedClient(mount))).not.toContain("secretvalue")
})

test("a refused session is in neither cache while the form shows the refusal", async () => {
  const mount = vi.spyOn(QueryClient.prototype, "mount")
  const refusal =
    "A scan with a session runs over HTTPS only, and the site has plain HTTP URLs: http://example.com/. Change them to https, or start the scan without a session."
  openNewScan({ "POST /api/v1/sites/1/scans": json({ error: refusal, fields: {} }, 400) })
  const user = userEvent.setup()
  const session = await screen.findByRole("textbox", { name: "Session (optional)" })
  await user.type(session, "Cookie: secretvalue")
  await user.click(screen.getByRole("button", { name: "Start scan" }))
  expect(await screen.findByText(refusal)).toBeInTheDocument()
  expect(cached(mountedClient(mount))).not.toContain("secretvalue")
})

// A refused start stays in the mutation cache for minutes after the form
// goes, and its mutationFn reads the session from the field, so leaving the
// form empties the field.
test("leaving the form after a refused start empties the session field", async () => {
  const refusal = "Session header 1: enter its name, or start the scan without a session."
  openNewScan({ "POST /api/v1/sites/1/scans": json({ error: refusal, fields: {} }, 400) })
  const user = userEvent.setup()
  const session = await screen.findByRole("textbox", { name: "Session (optional)" })
  await user.type(session, "Cookie: secretvalue")
  await user.click(screen.getByRole("button", { name: "Start scan" }))
  expect(await screen.findByText(refusal)).toBeInTheDocument()
  await user.click(screen.getByRole("link", { name: "Cancel" }))
  expect(await screen.findByRole("heading", { level: 1, name: "Example" })).toBeInTheDocument()
  expect(session).not.toBeInTheDocument()
  expect(session).toHaveValue("")
})

test("a refused session shows the server's message and keeps what was typed", async () => {
  const refusal =
    "Session header 2: remove the # from its value, since nuclei cuts a header there, or start the scan without a session."
  openNewScan({ "POST /api/v1/sites/1/scans": json({ error: refusal, fields: {} }, 400) })
  const user = userEvent.setup()
  const session = await screen.findByRole("textbox", { name: "Session (optional)" })
  await user.type(session, "Cookie: a=1{Enter}X-Test: a#b")
  await user.click(screen.getByRole("button", { name: "Start scan" }))
  expect(await screen.findByText(refusal)).toBeInTheDocument()
  expect(screen.getByText("Scan not started")).toBeInTheDocument()
  expect(session).toHaveValue("Cookie: a=1\nX-Test: a#b")
  expect(location.pathname).toBe("/sites/1/scans/new")
})

test("a session line without a colon is named by its number, never quoted, and nothing is sent", async () => {
  const requests = openNewScan({})
  const user = userEvent.setup()
  const session = await screen.findByRole("textbox", { name: "Session (optional)" })
  await user.type(session, "Cookie: a=1{Enter}{Enter}notaheader")
  await user.click(screen.getByRole("button", { name: "Start scan" }))
  // The server counts headers the same way: blank lines are not headers.
  await waitFor(() =>
    expect(session).toHaveAccessibleDescription(
      expect.stringContaining("Header 2 has no colon. Write each header as Name: value."),
    ),
  )
  expect(session).toBeInvalid()
  expect(session).not.toHaveAccessibleDescription(expect.stringContaining("notaheader"))
  expect(starts(requests)).toEqual([])
})

test("a session line without a colon replaces an earlier refusal from the server", async () => {
  const refusal = "Session header 1: enter its name, or start the scan without a session."
  const requests = openNewScan({
    "POST /api/v1/sites/1/scans": json({ error: refusal, fields: {} }, 400),
  })
  const user = userEvent.setup()
  const session = await screen.findByRole("textbox", { name: "Session (optional)" })
  await user.type(session, ": a=1")
  await user.click(screen.getByRole("button", { name: "Start scan" }))
  expect(await screen.findByText(refusal)).toBeInTheDocument()
  await user.clear(session)
  await user.type(session, "notaheader")
  await user.click(screen.getByRole("button", { name: "Start scan" }))
  await waitFor(() =>
    expect(session).toHaveAccessibleDescription(expect.stringContaining("Header 1 has no colon")),
  )
  expect(screen.queryByText(refusal)).not.toBeInTheDocument()
  expect(screen.queryByText("Scan not started")).not.toBeInTheDocument()
  expect(starts(requests)).toHaveLength(1)
})

test("the new scan page's trail leads from Sites through its site to it", async () => {
  openNewScan({})
  await expectTrail(
    [
      ["Sites", "/"],
      ["Example", "/sites/1"],
    ],
    "Start a scan",
  )
  expect(screen.getByRole("link", { name: "Cancel" })).toHaveAttribute("href", "/sites/1")
  expect(screen.getByText(/example\.com, www\.example\.com/)).toBeInTheDocument()
})

test("a new scan of a site that does not exist says so, with the way back to the sites", async () => {
  openNewScan({ "GET /api/v1/sites/1": json({ error: "no such site", fields: {} }, 404) })
  const alert = await screen.findByRole("alert")
  expect(within(alert).getByText("Site could not be loaded")).toBeInTheDocument()
  expect(within(alert).getByText("no such site")).toBeInTheDocument()
  await expectTrail([["Sites", "/"]], "Start a scan")
  expect(screen.queryByRole("button", { name: "Start scan" })).not.toBeInTheDocument()
})
