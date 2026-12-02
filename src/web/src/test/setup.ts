import "@testing-library/jest-dom/vitest"
import { cleanup } from "@solidjs/testing-library"
import { afterEach, beforeEach, vi } from "vitest"
import { stubColorScheme } from "./media"

beforeEach(() => {
  stubColorScheme(false)
})

// Every stub and mock is undone here, never inside a test body (HRW 11.4).
// The testing library unmounts on its own only when vitest's globals are on,
// and they are off.
afterEach(() => {
  cleanup()
  vi.useRealTimers()
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
  localStorage.clear()
  document.documentElement.classList.remove("dark")
  history.replaceState(null, "", "/")
})
