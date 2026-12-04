import { vi } from "vitest"

/** The media queries a test controls: the system colour scheme, and whether
 *  the window is at least md (48rem) wide. */
export type ColorScheme = {
  setDark(dark: boolean): void
  setWide(wide: boolean): void
}

const darkQuery = "(prefers-color-scheme: dark)"
const wideQuery = "(min-width: 48rem)"

/**
 * Stubs window.matchMedia, which jsdom lacks. It answers prefers-color-scheme
 * dark and the md width query, narrow until setWide says otherwise, and no
 * other query. Each list it returns keeps its own change listeners, as a
 * browser's does, so setDark and setWide tell only the listeners of their own
 * query, each with an event that carries the new answer.
 */
export function stubColorScheme(initiallyDark: boolean): ColorScheme {
  const answers = new Map<string, boolean>([
    [darkQuery, initiallyDark],
    [wideQuery, false],
  ])
  const listeners = new Map<string, Set<(event: { matches: boolean; media: string }) => void>>()
  const list = (query: string) => {
    const own = listeners.get(query) ?? new Set()
    listeners.set(query, own)
    return {
      media: query,
      get matches() {
        return answers.get(query) ?? false
      },
      addEventListener: (_type: string, listener: (event: { matches: boolean }) => void) =>
        own.add(listener),
      removeEventListener: (_type: string, listener: (event: { matches: boolean }) => void) =>
        own.delete(listener),
    }
  }
  const change = (query: string, matches: boolean) => {
    answers.set(query, matches)
    for (const listener of listeners.get(query) ?? []) listener({ matches, media: query })
  }
  vi.stubGlobal("matchMedia", list)
  return {
    setDark: (dark) => change(darkQuery, dark),
    setWide: (wide) => change(wideQuery, wide),
  }
}
