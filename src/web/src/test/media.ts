import { vi } from "vitest"

/** A colour scheme a test controls. */
export type ColorScheme = { setDark(dark: boolean): void }

/**
 * Stubs window.matchMedia, which jsdom lacks, with one prefers-color-scheme
 * answer. setDark changes the answer and tells every change listener, as a
 * browser does when the system theme changes.
 */
export function stubColorScheme(initiallyDark: boolean): ColorScheme {
  let dark = initiallyDark
  const listeners = new Set<() => void>()
  const list = (query: string) => ({
    media: query,
    get matches() {
      return query === "(prefers-color-scheme: dark)" && dark
    },
    addEventListener: (_type: string, listener: () => void) => listeners.add(listener),
    removeEventListener: (_type: string, listener: () => void) => listeners.delete(listener),
  })
  vi.stubGlobal("matchMedia", list)
  return {
    setDark(next) {
      dark = next
      for (const listener of listeners) listener()
    },
  }
}
