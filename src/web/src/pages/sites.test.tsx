import { render, screen, within } from "@solidjs/testing-library"
import userEvent from "@testing-library/user-event"
import { expect, test, vi } from "vitest"
import { App } from "~/App"
import { type Handler, json, pending, stubApi } from "~/test/api"
import { expectTrail } from "~/test/trail"

const example = {
  id: 1,
  name: "Example",
  urls: ["https://example.com/", "https://www.example.com/login"],
  hosts: ["example.com", "www.example.com"],
  created_at: "2026-12-01T10:00:00Z",
}

const shop = {
  id: 2,
  name: "Shop",
  urls: ["https://shop.example.org/"],
  hosts: ["shop.example.org"],
  created_at: "2026-12-02T10:00:00Z",
}

test("the sites list shows a skeleton while it loads", async () => {
  stubApi({ "GET /api/v1/sites": pending })
  render(() => <App />)
  expect(await screen.findByRole("status", { name: "Loading sites" })).toBeInTheDocument()
  expect(screen.queryByRole("table")).not.toBeInTheDocument()
})

test("the top bar's trail is Sites alone, the current page", async () => {
  stubApi({ "GET /api/v1/sites": json([example]) })
  render(() => <App />)
  await expectTrail([], "Sites")
})

test("an empty sites list says how to add a site, on a card as the list would be", async () => {
  stubApi({ "GET /api/v1/sites": json([]) })
  render(() => <App />)
  const empty = await screen.findByText("No sites saved. Add a site to scan it.")
  expect(empty.closest('[data-slot="card"]')).not.toBeNull()
  expect(screen.getByRole("link", { name: "Add site" })).toHaveAttribute("href", "/sites/new")
  expect(screen.queryByRole("table")).not.toBeInTheDocument()
})

test("a failed sites list says what failed and retries on request", async () => {
  vi.useFakeTimers({ shouldAdvanceTime: true })
  stubApi({ "GET /api/v1/sites": json({ error: "internal error", fields: {} }, 500) })
  render(() => <App />)
  // Past the query's own retries of a server error, which back off for
  // about seven seconds.
  await vi.advanceTimersByTimeAsync(10_000)
  const alert = await screen.findByRole("alert")
  expect(within(alert).getByText("Sites could not be loaded")).toBeInTheDocument()
  expect(
    within(alert).getByText(
      "Outrider failed on this request. Check its log for the cause, then retry.",
    ),
  ).toBeInTheDocument()
  stubApi({ "GET /api/v1/sites": json([example]) })
  await userEvent.click(screen.getByRole("button", { name: "Retry" }))
  expect(
    await within(screen.getByRole("main")).findByRole("link", { name: "Example" }),
  ).toBeInTheDocument()
})

test("a request that times out is not retried", async () => {
  // A retry would wait out the 10 s timeout again, three more times.
  const requests = stubApi({
    "GET /api/v1/sites": () => {
      throw new DOMException("The operation timed out.", "TimeoutError")
    },
  })
  render(() => <App />)
  const alert = await screen.findByRole("alert")
  expect(
    within(alert).getByText(
      "Outrider did not answer within 10 s. Check that it is running, then retry.",
    ),
  ).toBeInTheDocument()
  expect(requests.filter((r) => r.path === "/api/v1/sites")).toHaveLength(1)
})

test("a failed refetch keeps the loaded sites", async () => {
  vi.useFakeTimers({ shouldAdvanceTime: true })
  let answer: Handler = json([example])
  stubApi({ "GET /api/v1/sites": (init) => answer(init) })
  render(() => <App />)
  await within(screen.getByRole("main")).findByRole("link", { name: "Example" })
  answer = json({ error: "internal error", fields: {} }, 500)
  // The owner comes back to the tab, which refetches the stale list.
  window.dispatchEvent(new Event("visibilitychange"))
  await vi.advanceTimersByTimeAsync(10_000)
  expect(
    within(screen.getByRole("main")).getByRole("link", { name: "Example" }),
  ).toBeInTheDocument()
  expect(screen.queryByText("Sites could not be loaded")).not.toBeInTheDocument()
})

test("the sites list shows each site with its hosts and links to it", async () => {
  stubApi({ "GET /api/v1/sites": json([example, shop]) })
  render(() => <App />)
  // The page's table, not the rail, which lists the same sites.
  const page = screen.getByRole("main")
  expect(await within(page).findByRole("link", { name: "Example" })).toHaveAttribute(
    "href",
    "/sites/1",
  )
  expect(within(page).getByRole("link", { name: "Shop" })).toHaveAttribute("href", "/sites/2")
  const row = screen.getByRole("row", { name: /Example/ })
  expect(within(row).getByText("example.com, www.example.com")).toBeInTheDocument()
  expect(screen.getByRole("link", { name: "Add site" })).toHaveAttribute("href", "/sites/new")
})
