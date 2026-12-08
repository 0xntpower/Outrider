import { render, screen, waitFor, within } from "@solidjs/testing-library"
import userEvent from "@testing-library/user-event"
import { expect, test } from "vitest"
import { App } from "~/App"
import { type Handler, json, pending, stubApi } from "~/test/api"
import { stubColorScheme } from "~/test/media"
import { trail } from "~/test/trail"
import { followSystemTheme } from "~/theme"

const example = {
  id: 1,
  name: "Example",
  urls: ["https://example.com/"],
  hosts: ["example.com"],
  created_at: "2026-12-01T10:00:00Z",
}

const shop = {
  id: 2,
  name: "Shop",
  urls: ["https://shop.example.org/"],
  hosts: ["shop.example.org"],
  created_at: "2026-12-02T10:00:00Z",
}

const scan = {
  id: 9,
  site_id: 1,
  level: "safe",
  route: "direct",
  has_session: false,
  urls: example.urls,
  hosts: example.hosts,
  status: "completed",
  blocked_warning: false,
  blocked_reason: "",
  queued_at: "2026-12-02T09:00:00Z",
  runs: [{ scanner: "zap", state: "completed" }],
  refusals: [],
  other_hosts: [],
  third_party: [],
  coverage_warning: false,
  certificate_changed: false,
  exits: [],
}

/** Opens path with the sites Example and Shop saved. */
function open(path: string, routes: Record<string, Handler> = {}) {
  stubApi({ "GET /api/v1/sites": json([example, shop]), ...routes })
  history.pushState(null, "", path)
  render(() => <App />)
}

/** The rail's navigation: the one beside the page, not the drawer's. */
const rail = () => screen.getByRole("navigation", { name: "Main" })

test("the rail lists the saved sites under Sites, each linked to its page", async () => {
  open("/")
  const nav = rail()
  expect(within(nav).getByRole("link", { name: "Sites" })).toHaveAttribute("href", "/")
  expect(await within(nav).findByRole("link", { name: "Example" })).toHaveAttribute(
    "href",
    "/sites/1",
  )
  expect(within(nav).getByRole("link", { name: "Shop" })).toHaveAttribute("href", "/sites/2")
})

test("on the sites list Sites is the current page and no site is", async () => {
  open("/")
  const nav = rail()
  await within(nav).findByRole("link", { name: "Example" })
  expect(within(nav).getByRole("link", { name: "Sites" })).toHaveAttribute("aria-current", "page")
  expect(within(nav).getByRole("link", { name: "Example" })).not.toHaveAttribute("aria-current")
  expect(within(nav).getByRole("link", { name: "Shop" })).not.toHaveAttribute("aria-current")
})

test("on the add site page Sites is current", async () => {
  open("/sites/new")
  const nav = rail()
  await within(nav).findByRole("link", { name: "Example" })
  expect(within(nav).getByRole("link", { name: "Sites" })).toHaveAttribute("aria-current", "true")
  expect(within(nav).getByRole("link", { name: "Example" })).not.toHaveAttribute("aria-current")
})

test("on a site's page its entry is the current page", async () => {
  open("/sites/1", { "GET /api/v1/sites/1": json(example), "GET /api/v1/sites/1/scans": pending })
  const nav = rail()
  expect(await within(nav).findByRole("link", { name: "Example" })).toHaveAttribute(
    "aria-current",
    "page",
  )
  expect(within(nav).getByRole("link", { name: "Shop" })).not.toHaveAttribute("aria-current")
  expect(within(nav).getByRole("link", { name: "Sites" })).not.toHaveAttribute("aria-current")
})

test("on a site's edit and new scan pages its entry is current", async () => {
  open("/sites/2/edit", { "GET /api/v1/sites/2": json(shop) })
  expect(await within(rail()).findByRole("link", { name: "Shop" })).toHaveAttribute(
    "aria-current",
    "true",
  )
})

test("on a scan's page the entry of its site is current", async () => {
  open("/scans/9", {
    "GET /api/v1/scans/9": json(scan),
    "GET /api/v1/sites/1": json(example),
    "GET /api/v1/scans/9/findings": pending,
  })
  const nav = rail()
  await waitFor(() =>
    expect(within(nav).getByRole("link", { name: "Example" })).toHaveAttribute(
      "aria-current",
      "true",
    ),
  )
  expect(within(nav).getByRole("link", { name: "Shop" })).not.toHaveAttribute("aria-current")
})

test("the rail's foot links to the page that connects an agent", async () => {
  open("/")
  const user = userEvent.setup()
  const connect = screen.getByRole("link", { name: "Connect an agent" })
  expect(connect).toHaveAttribute("href", "/connect")
  expect(connect.querySelector("svg")).toHaveAttribute("aria-hidden", "true")
  await user.click(connect)
  await waitFor(() => expect(location.pathname).toBe("/connect"))
  expect(
    await screen.findByRole("heading", { level: 1, name: "Connect an agent" }),
  ).toBeInTheDocument()
})

test("following Connect an agent in the drawer closes it", async () => {
  open("/")
  const user = userEvent.setup()
  await user.click(screen.getByRole("button", { name: "Open navigation" }))
  const drawer = await screen.findByRole("dialog", { name: "Navigation" })
  await user.click(within(drawer).getByRole("link", { name: "Connect an agent" }))
  await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument())
  expect(location.pathname).toBe("/connect")
})

test("on the connect page no nav entry is current, and the foot's link is the current page", async () => {
  open("/connect")
  expect(
    await screen.findByRole("heading", { level: 1, name: "Connect an agent" }),
  ).toBeInTheDocument()
  const nav = rail()
  await within(nav).findByRole("link", { name: "Example" })
  for (const link of within(nav).getAllByRole("link")) {
    expect(link).not.toHaveAttribute("aria-current")
  }
  // The router marks a link to the location it is at.
  expect(screen.getByRole("link", { name: "Connect an agent" })).toHaveAttribute(
    "aria-current",
    "page",
  )
})

test("the rail says when no site is saved", async () => {
  stubApi({ "GET /api/v1/sites": json([]) })
  render(() => <App />)
  expect(await within(rail()).findByText("No sites saved.")).toBeInTheDocument()
})

test("the rail says when the sites could not be loaded, and retries on request", async () => {
  stubApi({ "GET /api/v1/sites": json({ error: "no such site", fields: {} }, 404) })
  render(() => <App />)
  expect(await within(rail()).findByText("Sites not loaded.")).toBeInTheDocument()
  stubApi({ "GET /api/v1/sites": json([example]) })
  await userEvent.click(within(rail()).getByRole("button", { name: "Retry loading the sites" }))
  expect(await within(rail()).findByRole("link", { name: "Example" })).toBeInTheDocument()
})

test("the top bar holds the menu button and the page's trail, and the brand is left to the rail", async () => {
  open("/")
  // The shell's header, the top bar. A page's own title block is a header
  // too, inside the page.
  const bar = screen.getByRole("button", { name: "Open navigation" }).closest("header")
  if (bar === null) throw new Error("the menu button is not in a header")
  expect(screen.getByRole("main")).not.toContainElement(bar)
  expect(bar).toContainElement(trail())
  expect(await within(trail()).findByText("Sites")).toHaveAttribute("aria-current", "page")
  expect(within(bar).queryByText("Outrider")).not.toBeInTheDocument()
})

test("focus runs from the menu button through the trail into the page", async () => {
  open("/sites/1", { "GET /api/v1/sites/1": json(example), "GET /api/v1/sites/1/scans": pending })
  const user = userEvent.setup()
  const start = await screen.findByRole("link", { name: "Start a scan" })
  screen.getByRole("button", { name: "Open navigation" }).focus()
  await user.tab()
  expect(within(trail()).getByRole("link", { name: "Sites" })).toHaveFocus()
  // The current crumb is no link, so the next stop is the page's first
  // control.
  await user.tab()
  expect(start).toHaveFocus()
})

test("the top bar opens the navigation in a drawer that holds focus and closes on Escape", async () => {
  open("/")
  const user = userEvent.setup()
  const menu = screen.getByRole("button", { name: "Open navigation" })
  await user.click(menu)
  const drawer = await screen.findByRole("dialog", { name: "Navigation" })
  const nav = within(drawer).getByRole("navigation", { name: "Main" })
  expect(within(nav).getByRole("link", { name: "Sites" })).toHaveAttribute("href", "/")
  expect(await within(nav).findByRole("link", { name: "Shop" })).toHaveAttribute("href", "/sites/2")
  await waitFor(() => expect(drawer).toContainElement(document.activeElement as HTMLElement))
  // Tab walks the drawer and never leaves it.
  for (let i = 0; i < 12; i++) {
    await user.tab()
    expect(drawer).toContainElement(document.activeElement as HTMLElement)
  }
  await user.keyboard("{Escape}")
  await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument())
  expect(menu).toHaveFocus()
})

test("following a link in the drawer closes it", async () => {
  open("/", { "GET /api/v1/sites/2": json(shop), "GET /api/v1/sites/2/scans": pending })
  const user = userEvent.setup()
  await user.click(screen.getByRole("button", { name: "Open navigation" }))
  const drawer = await screen.findByRole("dialog", { name: "Navigation" })
  await user.click(await within(drawer).findByRole("link", { name: "Shop" }))
  await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument())
  expect(location.pathname).toBe("/sites/2")
})

test("a theme chosen in the drawer is the one the rail shows", async () => {
  open("/")
  const user = userEvent.setup()
  await user.click(screen.getByRole("button", { name: "Open navigation" }))
  const drawer = await screen.findByRole("dialog", { name: "Navigation" })
  await user.click(within(drawer).getByRole("radio", { name: "Dark" }))
  expect(document.documentElement.classList.contains("dark")).toBe(true)
  await user.keyboard("{Escape}")
  await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument())
  expect(screen.getByRole("radio", { name: "Dark" })).toBeChecked()
})

test("Skip to content moves focus to the page", async () => {
  open("/")
  const user = userEvent.setup()
  await user.click(screen.getByRole("button", { name: "Skip to content" }))
  expect(screen.getByRole("main")).toHaveFocus()
})

test("widening the window past md closes the drawer", async () => {
  const media = stubColorScheme(false)
  open("/")
  const user = userEvent.setup()
  await user.click(screen.getByRole("button", { name: "Open navigation" }))
  await screen.findByRole("dialog", { name: "Navigation" })
  media.setWide(true)
  await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument())
})

test("the page follows a change of the system colour scheme with the shell on screen", async () => {
  const media = stubColorScheme(false)
  followSystemTheme()
  open("/")
  await within(rail()).findByRole("link", { name: "Example" })
  media.setDark(true)
  expect(document.documentElement.classList.contains("dark")).toBe(true)
  expect(screen.getByRole("radio", { name: "System" })).toBeChecked()
})

test("a rail link opens its site while the rail's sites list is being read again", async () => {
  let sites: Handler = json([example, shop])
  stubApi({
    "GET /api/v1/sites": (init) => sites(init),
    "GET /api/v1/sites/2": json(shop),
    "GET /api/v1/sites/2/scans": json([]),
  })
  render(() => <App />)
  const nav = rail()
  await within(nav).findByRole("link", { name: "Shop" })
  sites = pending
  // The owner comes back to the tab, which reads the stale list again.
  window.dispatchEvent(new Event("visibilitychange"))
  const user = userEvent.setup()
  await user.click(within(nav).getByRole("link", { name: "Shop" }))
  await waitFor(() => expect(location.pathname).toBe("/sites/2"))
  expect(await screen.findByRole("heading", { level: 1, name: "Shop" })).toBeInTheDocument()
  expect(screen.queryByRole("heading", { level: 1, name: "Sites" })).not.toBeInTheDocument()
})
