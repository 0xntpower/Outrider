import { render, screen, waitFor, within } from "@solidjs/testing-library"
import userEvent from "@testing-library/user-event"
import { expect, test, vi } from "vitest"
import { App } from "~/App"
import { type Handler, json, pending, type SentRequest, sentBody, stubApi } from "~/test/api"
import { expectTrail, trail } from "~/test/trail"

const example = {
  id: 1,
  name: "Example",
  urls: ["https://example.com/", "https://www.example.com/login"],
  hosts: ["example.com", "www.example.com"],
  created_at: "2026-12-01T10:00:00Z",
}

function openNewSite() {
  history.pushState(null, "", "/sites/new")
  render(() => <App />)
}

const writes = (requests: SentRequest[]) => requests.filter((r) => r.method !== "GET")

test("a new site sends one URL per line, trimmed, and opens the site", async () => {
  const created = { ...example, id: 3, urls: ["https://example.com/", "https://example.com/login"] }
  const requests = stubApi({
    "POST /api/v1/sites": json(created, 201),
    "GET /api/v1/sites/3": json(created),
    "GET /api/v1/sites/3/scans": json([]),
  })
  openNewSite()
  const user = userEvent.setup()
  await user.type(await screen.findByRole("textbox", { name: "Name" }), "Example")
  await user.type(
    screen.getByRole("textbox", { name: "Start URLs" }),
    "  https://example.com  {Enter}{Enter}   {Enter}https://example.com/login{Enter}",
  )
  await user.click(screen.getByRole("button", { name: "Add site" }))
  expect(await screen.findByRole("heading", { level: 1, name: "Example" })).toBeInTheDocument()
  expect(location.pathname).toBe("/sites/3")
  expect(writes(requests)).toHaveLength(1)
  expect(sentBody(writes(requests)[0])).toEqual({
    name: "Example",
    urls: ["https://example.com", "https://example.com/login"],
  })
})

test("the start URLs field is not spellchecked", async () => {
  stubApi({})
  openNewSite()
  const urls = await screen.findByRole("textbox", { name: "Start URLs" })
  expect(urls).toHaveAttribute("spellcheck", "false")
})

test("a refused site shows each error next to its field, a URL's by its line", async () => {
  stubApi({
    "POST /api/v1/sites": json(
      {
        error: "the site is not valid",
        fields: {
          name: "enter a name",
          "urls[0]": "start the URL with http:// or https://",
          "urls[1]": "add the host, as in https://example.com/",
        },
      },
      400,
    ),
  })
  openNewSite()
  const user = userEvent.setup()
  // The blank line is not sent, so the server's urls[1] is the third line.
  await user.type(
    await screen.findByRole("textbox", { name: "Start URLs" }),
    "ftp://example.com{Enter}{Enter}https://",
  )
  await user.click(screen.getByRole("button", { name: "Add site" }))
  const name = screen.getByRole("textbox", { name: "Name" })
  await waitFor(() =>
    expect(name).toHaveAccessibleDescription(expect.stringContaining("enter a name")),
  )
  expect(name).toBeInvalid()
  const urls = screen.getByRole("textbox", { name: "Start URLs" })
  expect(urls).toBeInvalid()
  expect(urls).toHaveAccessibleDescription(
    expect.stringContaining("Line 1, ftp://example.com: start the URL with http:// or https://"),
  )
  expect(urls).toHaveAccessibleDescription(
    expect.stringContaining("Line 3, https://: add the host, as in https://example.com/"),
  )
  // The owner fixes the lines in place, so what they typed stays.
  expect(urls).toHaveValue("ftp://example.com\n\nhttps://")
  expect(screen.queryByText("the site is not valid")).not.toBeInTheDocument()
  expect(location.pathname).toBe("/sites/new")
})

test("a problem with the URL list as a whole shows under the URLs", async () => {
  stubApi({
    "POST /api/v1/sites": json(
      { error: "the site is not valid", fields: { urls: "add at least one start URL" } },
      400,
    ),
  })
  openNewSite()
  const user = userEvent.setup()
  await user.type(await screen.findByRole("textbox", { name: "Name" }), "Example")
  await user.click(screen.getByRole("button", { name: "Add site" }))
  const urls = screen.getByRole("textbox", { name: "Start URLs" })
  await waitFor(() =>
    expect(urls).toHaveAccessibleDescription(expect.stringContaining("add at least one start URL")),
  )
})

test("a name another site has shows under the name", async () => {
  stubApi({
    "POST /api/v1/sites": json(
      { error: "another site has this name", fields: { name: "another site has this name" } },
      409,
    ),
  })
  openNewSite()
  const user = userEvent.setup()
  await user.type(await screen.findByRole("textbox", { name: "Name" }), "Example")
  await user.type(screen.getByRole("textbox", { name: "Start URLs" }), "https://example.com")
  await user.click(screen.getByRole("button", { name: "Add site" }))
  const name = screen.getByRole("textbox", { name: "Name" })
  await waitFor(() =>
    expect(name).toHaveAccessibleDescription(expect.stringContaining("another site has this name")),
  )
})

test("a failure that names no field shows above the buttons", async () => {
  stubApi({ "POST /api/v1/sites": json({ error: "internal error", fields: {} }, 500) })
  openNewSite()
  const user = userEvent.setup()
  await user.type(await screen.findByRole("textbox", { name: "Name" }), "Example")
  await user.click(screen.getByRole("button", { name: "Add site" }))
  const alert = await screen.findByRole("alert")
  expect(within(alert).getByText("Site not saved")).toBeInTheDocument()
  expect(
    within(alert).getByText(
      "Outrider failed on this request. Check its log for the cause, then retry.",
    ),
  ).toBeInTheDocument()
})

test("editing a site starts from its saved values and saves them with PUT", async () => {
  let saved = example
  const requests = stubApi({
    "GET /api/v1/sites/1": () => Response.json(saved),
    "PUT /api/v1/sites/1": (init) => {
      const body = JSON.parse(String(init?.body)) as { name: string }
      saved = { ...example, name: body.name }
      return Response.json(saved)
    },
    "GET /api/v1/sites": () => Response.json([saved]),
    "GET /api/v1/sites/1/scans": json([]),
  })
  history.pushState(null, "", "/sites/1/edit")
  render(() => <App />)
  const user = userEvent.setup()
  const name = await screen.findByRole("textbox", { name: "Name" })
  expect(name).toHaveValue("Example")
  expect(screen.getByRole("textbox", { name: "Start URLs" })).toHaveValue(
    "https://example.com/\nhttps://www.example.com/login",
  )
  await user.clear(name)
  await user.type(name, "Renamed")
  await user.click(screen.getByRole("button", { name: "Save changes" }))
  expect(await screen.findByRole("heading", { level: 1, name: "Renamed" })).toBeInTheDocument()
  expect(location.pathname).toBe("/sites/1")
  expect(writes(requests).map((r) => r.method)).toEqual(["PUT"])
  expect(sentBody(writes(requests)[0])).toEqual({
    name: "Renamed",
    urls: ["https://example.com/", "https://www.example.com/login"],
  })
})

test("a failed background refetch of the site keeps the edit form and what was typed", async () => {
  vi.useFakeTimers({ shouldAdvanceTime: true })
  let answer: Handler = json(example)
  stubApi({ "GET /api/v1/sites/1": (init) => answer(init) })
  history.pushState(null, "", "/sites/1/edit")
  render(() => <App />)
  const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime })
  const name = await screen.findByRole("textbox", { name: "Name" })
  await user.type(name, " draft")
  answer = json({ error: "internal error", fields: {} }, 500)
  // The owner comes back to the tab, which refetches the stale site.
  window.dispatchEvent(new Event("visibilitychange"))
  await vi.advanceTimersByTimeAsync(10_000)
  expect(screen.getByRole("textbox", { name: "Name" })).toHaveValue("Example draft")
  expect(screen.queryByText("Site could not be loaded")).not.toBeInTheDocument()
})

test("the add site page's trail leads from Sites to it", async () => {
  openNewSite()
  await expectTrail([["Sites", "/"]], "Add site")
})

test("the edit page's trail leads from Sites through the site to it", async () => {
  stubApi({ "GET /api/v1/sites/1": json(example) })
  history.pushState(null, "", "/sites/1/edit")
  render(() => <App />)
  await screen.findByRole("textbox", { name: "Name" })
  await expectTrail(
    [
      ["Sites", "/"],
      ["Example", "/sites/1"],
    ],
    "Edit site",
  )
})

test("an edit page for a site that does not exist offers the way back", async () => {
  stubApi({ "GET /api/v1/sites/9": json({ error: "no such site", fields: {} }, 404) })
  history.pushState(null, "", "/sites/9/edit")
  render(() => <App />)
  const alert = await screen.findByRole("alert")
  expect(within(alert).getByText("Site could not be loaded")).toBeInTheDocument()
  expect(within(alert).getByText("no such site")).toBeInTheDocument()
  await expectTrail([["Sites", "/"]], "Edit site")
  expect(within(trail()).getByRole("link", { name: "Sites" })).toHaveAttribute("href", "/")
})

/** Waits for the rail to show the sites list, then leaves every later read
 *  of the list unanswered, so a save meets the rail showing a list whose
 *  refetch is still out. */
async function railLoadedThenRefetching(answer: { sites: Handler }) {
  await within(screen.getByRole("navigation", { name: "Main" })).findByRole("link", {
    name: "Example",
  })
  answer.sites = pending
}

// The rail shows the sites list on every page, and a save reads it again. The
// saved site opens on the save's answer, not on that read's.
test("an added site opens while the rail's sites list is being read again", async () => {
  const shop = { ...example, id: 3, name: "Shop" }
  const list = { sites: json([example]) }
  stubApi({
    "GET /api/v1/sites": (init) => list.sites(init),
    "POST /api/v1/sites": json(shop, 201),
    "GET /api/v1/sites/3": json(shop),
    "GET /api/v1/sites/3/scans": json([]),
  })
  openNewSite()
  await railLoadedThenRefetching(list)
  const user = userEvent.setup()
  await user.type(await screen.findByRole("textbox", { name: "Name" }), "Shop")
  await user.type(screen.getByRole("textbox", { name: "Start URLs" }), "https://example.com/")
  await user.click(screen.getByRole("button", { name: "Add site" }))
  expect(await screen.findByRole("heading", { level: 1, name: "Shop" })).toBeInTheDocument()
  expect(location.pathname).toBe("/sites/3")
})

test("an edited site opens while the rail's sites list is being read again", async () => {
  const list = { sites: json([example]) }
  let site: Handler = json(example)
  stubApi({
    "GET /api/v1/sites": (init) => list.sites(init),
    "GET /api/v1/sites/1": (init) => site(init),
    "PUT /api/v1/sites/1": () => {
      site = json({ ...example, name: "Renamed" })
      return site(undefined)
    },
    "GET /api/v1/sites/1/scans": json([]),
  })
  history.pushState(null, "", "/sites/1/edit")
  render(() => <App />)
  await railLoadedThenRefetching(list)
  const user = userEvent.setup()
  const name = await screen.findByRole("textbox", { name: "Name" })
  await user.clear(name)
  await user.type(name, "Renamed")
  await user.click(screen.getByRole("button", { name: "Save changes" }))
  expect(await screen.findByRole("heading", { level: 1, name: "Renamed" })).toBeInTheDocument()
  expect(location.pathname).toBe("/sites/1")
})

test("the rail shows an added site once it reads the list again", async () => {
  const shop = { ...example, id: 3, name: "Shop" }
  let sites: Handler = json([example])
  stubApi({
    "GET /api/v1/sites": (init) => sites(init),
    "POST /api/v1/sites": () => {
      sites = json([example, shop])
      return Response.json(shop, { status: 201 })
    },
    "GET /api/v1/sites/3": json(shop),
    "GET /api/v1/sites/3/scans": json([]),
  })
  openNewSite()
  const nav = screen.getByRole("navigation", { name: "Main" })
  await within(nav).findByRole("link", { name: "Example" })
  const user = userEvent.setup()
  await user.type(await screen.findByRole("textbox", { name: "Name" }), "Shop")
  await user.type(screen.getByRole("textbox", { name: "Start URLs" }), "https://example.com/")
  await user.click(screen.getByRole("button", { name: "Add site" }))
  expect(await within(nav).findByRole("link", { name: "Shop" })).toHaveAttribute(
    "aria-current",
    "page",
  )
})

test("the rail shows a renamed site once it reads the list again", async () => {
  let sites: Handler = json([example])
  let site: Handler = json(example)
  stubApi({
    "GET /api/v1/sites": (init) => sites(init),
    "GET /api/v1/sites/1": (init) => site(init),
    "PUT /api/v1/sites/1": () => {
      site = json({ ...example, name: "Renamed" })
      sites = json([{ ...example, name: "Renamed" }])
      return site(undefined)
    },
    "GET /api/v1/sites/1/scans": json([]),
  })
  history.pushState(null, "", "/sites/1/edit")
  render(() => <App />)
  const nav = screen.getByRole("navigation", { name: "Main" })
  await within(nav).findByRole("link", { name: "Example" })
  const user = userEvent.setup()
  const name = await screen.findByRole("textbox", { name: "Name" })
  await user.clear(name)
  await user.type(name, "Renamed")
  await user.click(screen.getByRole("button", { name: "Save changes" }))
  expect(await within(nav).findByRole("link", { name: "Renamed" })).toHaveAttribute(
    "aria-current",
    "page",
  )
  expect(within(nav).queryByRole("link", { name: "Example" })).not.toBeInTheDocument()
})

test("Cancel on a new site goes back to the sites list", async () => {
  stubApi({ "GET /api/v1/sites": json([]) })
  openNewSite()
  const user = userEvent.setup()
  await user.click(await screen.findByRole("link", { name: "Cancel" }))
  expect(await screen.findByRole("heading", { level: 1, name: "Sites" })).toBeInTheDocument()
})
