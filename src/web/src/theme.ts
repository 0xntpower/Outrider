import { type Accessor, createSignal } from "solid-js"

/** A theme choice. "system" follows the browser's prefers-color-scheme. */
export type Theme = "light" | "dark" | "system"

// The same key and query the inline script in index.html uses for the first
// paint (HRW 4.4).
const storageKey = "outrider.theme"
const darkQuery = "(prefers-color-scheme: dark)"

/** Whether value is one of the three theme choices. */
export function isTheme(value: unknown): value is Theme {
  return value === "light" || value === "dark" || value === "system"
}

/** The stored choice, or "system" when there is none or storage refuses. */
export function readTheme(): Theme {
  try {
    const stored = localStorage.getItem(storageKey)
    return isTheme(stored) ? stored : "system"
  } catch {
    // Storage can be refused outright (privacy settings, a sandboxed frame).
    return "system"
  }
}

/** Sets or clears the dark class on the root element for theme. */
export function applyTheme(theme: Theme): void {
  const dark = theme === "dark" || (theme === "system" && window.matchMedia(darkQuery).matches)
  document.documentElement.classList.toggle("dark", dark)
}

/** Stores theme for this browser and applies it. */
export function setTheme(theme: Theme): void {
  try {
    localStorage.setItem(storageKey, theme)
  } catch {
    // Refused storage costs only the memory of the choice. The page still
    // switches.
  }
  applyTheme(theme)
}

/** The theme choice as a signal and the way to change it, for the chrome to
 *  hand every theme control it draws, so the rail's and the drawer's show the
 *  same choice. It starts on the stored one, and choosing stores and applies
 *  the choice as setTheme does. */
export function createThemeChoice(): [theme: Accessor<Theme>, choose: (theme: Theme) => void] {
  const [theme, setChoice] = createSignal(readTheme())
  const choose = (next: Theme) => {
    setTheme(next)
    setChoice(next)
  }
  return [theme, choose]
}

/** Re-applies the system theme when the browser's colour scheme changes,
 *  for as long as the stored choice is "system" (HRW 4.3). Call once. */
export function followSystemTheme(): void {
  window.matchMedia(darkQuery).addEventListener("change", () => {
    if (readTheme() === "system") applyTheme("system")
  })
}
