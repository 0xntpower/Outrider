import { flush } from "solid-js"
import { expect, test, vi } from "vitest"
import { stubColorScheme } from "./test/media"
import { applyTheme, createThemeChoice, followSystemTheme, readTheme, setTheme } from "./theme"

function stubLocalStorageThrowing() {
  const refuse = () => {
    throw new DOMException("The operation is insecure.", "SecurityError")
  }
  vi.spyOn(Storage.prototype, "getItem").mockImplementation(refuse)
  vi.spyOn(Storage.prototype, "setItem").mockImplementation(refuse)
}

const isDark = () => document.documentElement.classList.contains("dark")

test("readTheme falls back to system when storage throws", () => {
  stubLocalStorageThrowing()
  expect(readTheme()).toBe("system")
})

test("readTheme is system when nothing is stored", () => {
  expect(readTheme()).toBe("system")
})

test("readTheme returns the stored choice", () => {
  localStorage.setItem("outrider.theme", "light")
  expect(readTheme()).toBe("light")
})

test("readTheme ignores a stored value that is no theme", () => {
  localStorage.setItem("outrider.theme", "blue")
  expect(readTheme()).toBe("system")
})

test("applyTheme sets the dark class for dark and clears it for light", () => {
  applyTheme("dark")
  expect(isDark()).toBe(true)
  applyTheme("light")
  expect(isDark()).toBe(false)
})

test("applyTheme in system mode follows the colour scheme", () => {
  stubColorScheme(true)
  applyTheme("system")
  expect(isDark()).toBe(true)
  stubColorScheme(false)
  applyTheme("system")
  expect(isDark()).toBe(false)
})

test("setTheme stores the choice and applies it", () => {
  setTheme("dark")
  expect(localStorage.getItem("outrider.theme")).toBe("dark")
  expect(isDark()).toBe(true)
})

test("setTheme still applies the choice when storage throws", () => {
  stubLocalStorageThrowing()
  setTheme("dark")
  expect(isDark()).toBe(true)
})

test("the page follows a change of colour scheme only while the choice is system", () => {
  const scheme = stubColorScheme(false)
  followSystemTheme()
  scheme.setDark(true)
  expect(isDark()).toBe(true)
  setTheme("light")
  scheme.setDark(false)
  scheme.setDark(true)
  expect(isDark()).toBe(false)
})

test("a theme choice starts on the stored choice, and choosing stores, applies and shows it", () => {
  localStorage.setItem("outrider.theme", "light")
  const [theme, choose] = createThemeChoice()
  expect(theme()).toBe("light")
  choose("dark")
  flush()
  expect(theme()).toBe("dark")
  expect(localStorage.getItem("outrider.theme")).toBe("dark")
  expect(isDark()).toBe(true)
})
