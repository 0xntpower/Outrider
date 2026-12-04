import { render, screen } from "@solidjs/testing-library"
import userEvent from "@testing-library/user-event"
import { expect, test, vi } from "vitest"
import { json, pending, stubApi } from "~/test/api"
import { expectTrail } from "~/test/trail"
import { App } from "./App"

test("the rail shows the running version", async () => {
  stubApi({
    "GET /healthz": json({ status: "ok", version: "0.1.0" }),
    "GET /api/v1/sites": pending,
  })
  render(() => <App />)
  expect(await screen.findByText("0.1.0")).toBeInTheDocument()
  expect(screen.getByRole("link", { name: "Outrider" })).toHaveAttribute("href", "/")
})

test("choosing Dark sets the dark class and remembers it", async () => {
  stubApi({ "GET /api/v1/sites": pending })
  render(() => <App />)
  await userEvent.click(screen.getByRole("radio", { name: "Dark" }))
  expect(document.documentElement.classList.contains("dark")).toBe(true)
  expect(localStorage.getItem("outrider.theme")).toBe("dark")
})

test("a failed health check says so in the rail and retries on request", async () => {
  vi.useFakeTimers({ shouldAdvanceTime: true })
  stubApi({
    "GET /healthz": json({ error: "starting" }, 503),
    "GET /api/v1/sites": pending,
  })
  render(() => <App />)
  // Past the query's own retries, which back off for about seven seconds.
  await vi.advanceTimersByTimeAsync(10_000)
  expect(await screen.findByText("Health check failed")).toBeInTheDocument()
  stubApi({
    "GET /healthz": json({ status: "ok", version: "0.1.0" }),
    "GET /api/v1/sites": pending,
  })
  await userEvent.click(screen.getByRole("button", { name: "Retry the health check" }))
  expect(await screen.findByText("0.1.0")).toBeInTheDocument()
})

test("an unknown address says there is no page there", async () => {
  stubApi({})
  history.pushState(null, "", "/no-such-page")
  render(() => <App />)
  expect(await screen.findByRole("heading", { name: "Page not found" })).toBeInTheDocument()
  await expectTrail([], "Page not found")
  expect(screen.getByRole("link", { name: "Go to the sites list" })).toHaveAttribute("href", "/")
})
