import "@testing-library/jest-dom/vitest"
import { cleanup } from "@solidjs/testing-library"
import { afterEach, beforeEach, vi } from "vitest"
import { stubColorScheme } from "./media"

// jsdom has no Popover API and no Web Animations, which UI SDK's dialogs use,
// and its stylesheet hides every popover. These are the stubs UI SDK's own
// testing guide gives for a framework's tests. They let a dialog render and
// close without exercising native popup or animation behaviour.
HTMLElement.prototype.showPopover ??= () => undefined
HTMLElement.prototype.hidePopover ??= () => undefined
Element.prototype.getAnimations ??= () => []
document.head.append(
  Object.assign(document.createElement("style"), {
    textContent: "[popover] { display: block !important }",
  }),
)
// UI SDK finds where focus may go with checkVisibility, which jsdom lacks, so
// a dialog would focus itself rather than its first button. This is the check
// UI SDK's own mount helper fills in: hidden, display or visibility on the
// element or an ancestor.
Element.prototype.checkVisibility ??= function (this: Element) {
  for (let node: Element | null = this; node !== null; node = node.parentElement) {
    if (node instanceof HTMLElement && node.hidden) return false
    const style = getComputedStyle(node)
    if (style.display === "none" || style.visibility === "hidden") return false
  }
  return this.isConnected
}
// The router restores the scroll position on navigation, which jsdom does not
// implement and reports on the console.
window.scrollTo = () => undefined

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
