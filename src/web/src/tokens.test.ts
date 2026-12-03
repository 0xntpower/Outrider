import { describe, expect, test } from "vitest"
import stylesheet from "./styles.css?raw"

type Hsl = readonly [hue: number, saturation: number, lightness: number]

/** The colour variables of one theme block, by name without the leading dashes. */
function themeBlock(selector: string): Map<string, Hsl> {
  const pattern = new RegExp(`(?:^|\\n)${selector.replace(".", "\\.")}\\s*\\{([^}]*)\\}`)
  const body = pattern.exec(stylesheet)?.[1]
  if (body === undefined) throw new Error(`styles.css has no ${selector} block`)
  const colours = new Map<string, Hsl>()
  for (const match of body.matchAll(/--([\w-]+):\s*([\d.]+)\s+([\d.]+)%\s+([\d.]+)%/g)) {
    const [, name, h, s, l] = match
    if (name && h && s && l) colours.set(name, [Number(h), Number(s), Number(l)])
  }
  return colours
}

/** The relative luminance of an HSL colour, by the sRGB formula WCAG uses. */
function luminance([h, s, l]: Hsl): number {
  const sat = s / 100
  const light = l / 100
  const a = sat * Math.min(light, 1 - light)
  const channel = (n: number) => {
    const k = (n + h / 30) % 12
    const value = light - a * Math.max(-1, Math.min(k - 3, 9 - k, 1))
    return value <= 0.04045 ? value / 12.92 : ((value + 0.055) / 1.055) ** 2.4
  }
  return 0.2126 * channel(0) + 0.7152 * channel(8) + 0.0722 * channel(4)
}

function contrast(a: Hsl, b: Hsl): number {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x)
  return ((hi ?? 0) + 0.05) / ((lo ?? 0) + 0.05)
}

// HRW 8.3 floors, plus 8.4's 3:1 for --input, which these values meet.
const floors: readonly [foreground: string, background: string, ratio: number][] = [
  ["foreground", "background", 7],
  ["foreground", "card", 7],
  ["muted-foreground", "background", 4.5],
  ["muted-foreground", "card", 4.5],
  ["primary-foreground", "primary", 4.5],
  ["success-foreground", "success", 4.5],
  ["warning-foreground", "warning", 4.5],
  ["destructive-foreground", "destructive", 4.5],
  // The muted badge, whose text sits on --muted.
  ["muted-foreground", "muted", 4.5],
  // The bad alert's title is text-destructive on the card, and text on the
  // ground can take it too.
  ["destructive", "card", 4.5],
  ["destructive", "background", 4.5],
  ["border", "background", 1.25],
  ["input", "background", 3],
]

const themes = { light: themeBlock(":root"), dark: themeBlock(".dark") }

test("both themes define the same colour keys", () => {
  expect([...themes.dark.keys()].sort()).toEqual([...themes.light.keys()].sort())
  expect(themes.light.size).toBeGreaterThan(0)
})

describe.each(Object.entries(themes))("the %s theme", (_name, colours) => {
  test.each(floors)("%s on %s reaches %s:1", (foreground, background, ratio) => {
    const fg = colours.get(foreground)
    const bg = colours.get(background)
    if (fg === undefined || bg === undefined)
      throw new Error(`missing ${foreground} or ${background}`)
    expect(contrast(fg, bg)).toBeGreaterThanOrEqual(ratio)
  })
})
