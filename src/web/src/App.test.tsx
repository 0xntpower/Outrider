import { render, screen } from "@solidjs/testing-library"
import userEvent from "@testing-library/user-event"
import { beforeEach, expect, test, vi } from "vitest"
import { App } from "./App"

function mockFetch(body: unknown, status = 200) {
  vi.stubGlobal(
    "fetch",
    vi.fn(async () => Response.json(body, { status })),
  )
}

beforeEach(() => {
  // No test reaches the network. A health check nobody answers stays loading.
  vi.stubGlobal(
    "fetch",
    vi.fn(() => new Promise<Response>(() => undefined)),
  )
})

test("shows the running version", async () => {
  mockFetch({ status: "ok", version: "0.1.0" })
  render(() => <App />)
  expect(await screen.findByText("0.1.0")).toBeInTheDocument()
})

test("choosing Dark sets the dark class and remembers it", async () => {
  render(() => <App />)
  await userEvent.click(screen.getByRole("radio", { name: "Dark" }))
  expect(document.documentElement.classList.contains("dark")).toBe(true)
  expect(localStorage.getItem("outrider.theme")).toBe("dark")
})

test("a failed health check says what failed and retries on request", async () => {
  vi.useFakeTimers({ shouldAdvanceTime: true })
  mockFetch({ error: "starting" }, 503)
  render(() => <App />)
  // Past the query's own retries, which back off for about seven seconds.
  await vi.advanceTimersByTimeAsync(10_000)
  expect(await screen.findByText("Health check failed")).toBeInTheDocument()
  expect(screen.getByText(/answered 503/)).toBeInTheDocument()
  mockFetch({ status: "ok", version: "0.1.0" })
  await userEvent.click(screen.getByRole("button", { name: "Retry" }))
  expect(await screen.findByText("0.1.0")).toBeInTheDocument()
})

test("an unknown address says there is no page there", async () => {
  history.pushState(null, "", "/no-such-page")
  render(() => <App />)
  expect(await screen.findByRole("heading", { name: "Page not found" })).toBeInTheDocument()
  expect(screen.getByRole("link", { name: "Go to the overview" })).toHaveAttribute("href", "/")
})
