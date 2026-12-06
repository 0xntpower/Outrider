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
  has_session: false,
  urls: example.urls,
  hosts: example.hosts,
  status: "queued",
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
  third_party: [],
  coverage_warning: false,
})

function openNewScan(routes: Record<string, Handler>): SentRequest[] {
  const requests = stubApi({
    "GET /api/v1/sites/1": json(example),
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
    confirm_attack: false,
    headers: [],
  })
  expect(location.pathname).toBe("/sites/1/scans/new")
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
  openNewScan({
    "POST /api/v1/sites/1/scans": json({ error: refusal, fields: {} }, 400),
    "GET /api/v1/sites/1/scans": json([]),
  })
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
