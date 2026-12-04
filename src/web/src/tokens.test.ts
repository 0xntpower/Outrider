import { describe, expect, test } from "vitest"
import stylesheet from "./styles.css?raw"

type Hsl = readonly [hue: number, saturation: number, lightness: number]
type Rgb = readonly [red: number, green: number, blue: number]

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

/** An HSL colour as 8-bit sRGB, the form the browser paints. */
function toRgb([h, s, l]: Hsl): Rgb {
  const sat = s / 100
  const light = l / 100
  const a = sat * Math.min(light, 1 - light)
  const channel = (n: number) => {
    const k = (n + h / 30) % 12
    return Math.round((light - a * Math.max(-1, Math.min(k - 3, 9 - k, 1))) * 255)
  }
  return [channel(0), channel(8), channel(4)]
}

/** The relative luminance of an sRGB colour, by the formula WCAG uses. */
function luminance(rgb: Rgb): number {
  const [r, g, b] = rgb.map((c) => {
    const value = c / 255
    return value <= 0.04045 ? value / 12.92 : ((value + 0.055) / 1.055) ** 2.4
  })
  return 0.2126 * (r ?? 0) + 0.7152 * (g ?? 0) + 0.0722 * (b ?? 0)
}

function contrast(a: Rgb, b: Rgb): number {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x)
  return ((hi ?? 0) + 0.05) / ((lo ?? 0) + 0.05)
}

/** fg at alpha over an opaque ground, as a tint such as bg-success/10 sits on a card. */
function over(fg: Rgb, ground: Rgb, alpha: number): Rgb {
  const mix = (i: 0 | 1 | 2) => Math.round(fg[i] * alpha + ground[i] * (1 - alpha))
  return [mix(0), mix(1), mix(2)]
}

type Pair = { name: string; fg: Rgb; bg: Rgb; floor: number }

// The pairs the reference panel palette's own token test measures, on the same
// names (HRW 8.3, 11.1), plus the tints Outrider's parts draw: a chip's and
// the active nav item's 10%, the filter's active segment at 15%, a
// destructive button's hover at 15%, and an alert's 6%.
function pairs(theme: string, tokens: Map<string, Hsl>): Pair[] {
  const c = (name: string): Rgb => {
    const value = tokens.get(name)
    if (value === undefined) throw new Error(`the ${theme} theme has no --${name}`)
    return toRgb(value)
  }
  const list: Pair[] = []
  const add = (name: string, fg: Rgb, bg: Rgb, floor: number) =>
    list.push({ name: `${theme}: ${name}`, fg, bg, floor })
  add("foreground on background", c("foreground"), c("background"), 7)
  add("foreground on card", c("card-foreground"), c("card"), 7)
  add("foreground on popover", c("popover-foreground"), c("popover"), 7)
  add("muted-foreground on card", c("muted-foreground"), c("card"), 4.5)
  add("muted-foreground on background", c("muted-foreground"), c("background"), 4.5)
  add("muted-foreground on muted, the muted chip", c("muted-foreground"), c("muted"), 4.5)
  add("foreground on muted, a hovered row", c("foreground"), c("muted"), 7)
  add("secondary-foreground on secondary", c("secondary-foreground"), c("secondary"), 4.5)
  add("secondary-foreground on card, a nav item", c("secondary-foreground"), c("card"), 4.5)
  add("accent-foreground on accent", c("accent-foreground"), c("accent"), 4.5)
  add("primary-foreground on primary", c("primary-foreground"), c("primary"), 4.5)
  add(
    "primary-foreground on the primary's hover",
    c("primary-foreground"),
    over(c("primary"), c("card"), 0.9),
    4.5,
  )
  add("primary link on background", c("primary"), c("background"), 4.5)
  add("primary link on card", c("primary"), c("card"), 4.5)
  add("focus ring on background", c("ring"), c("background"), 3)
  add("focus ring on card", c("ring"), c("card"), 3)
  add("border against background", c("border"), c("background"), 1.25)
  add("border against card", c("border"), c("card"), 1.25)
  // A control's edge: an input, a checkbox, a radio, at rest and filled.
  add("boundary against card", c("boundary"), c("card"), 3)
  add("boundary against background", c("boundary"), c("background"), 3)
  add("boundary against muted, a focused field", c("boundary"), c("muted"), 3)
  for (const ground of ["card", "background"]) {
    add(
      `primary on its 10% tint over ${ground}, the active nav item`,
      c("primary"),
      over(c("primary"), c(ground), 0.1),
      4.5,
    )
    add(
      `primary on its 15% tint over ${ground}, the active segment`,
      c("primary"),
      over(c("primary"), c(ground), 0.15),
      4.5,
    )
    add(
      `destructive on its 15% tint over ${ground}, a hovered destructive button`,
      c("destructive"),
      over(c("destructive"), c(ground), 0.15),
      4.5,
    )
  }
  for (const tone of ["success", "warning", "destructive"]) {
    add(`${tone}-foreground on ${tone}`, c(`${tone}-foreground`), c(tone), 4.5)
    add(`${tone} text on card`, c(tone), c("card"), 4.5)
    add(`${tone} text on background`, c(tone), c("background"), 4.5)
    for (const ground of ["card", "background"]) {
      const chip = over(c(tone), c(ground), 0.1)
      add(`${tone} text on its chip over ${ground}`, c(tone), chip, 4.5)
      add(`foreground on the ${tone} chip over ${ground}`, c("foreground"), chip, 7)
      const alert = over(c(tone), c(ground), 0.06)
      add(`foreground on the ${tone} alert over ${ground}`, c("foreground"), alert, 7)
      add(`muted-foreground on the ${tone} alert over ${ground}`, c("muted-foreground"), alert, 4.5)
    }
  }
  return list
}

const themes = { light: themeBlock(":root"), dark: themeBlock(".dark") }

test("both themes define the same colour keys", () => {
  expect([...themes.dark.keys()].sort()).toEqual([...themes.light.keys()].sort())
  expect(themes.light.size).toBeGreaterThanOrEqual(24)
})

describe.each(Object.entries(themes))("the %s theme", (name, colours) => {
  test.each(pairs(name, colours))("$name holds $floor:1", ({ fg, bg, floor }) => {
    expect(contrast(fg, bg)).toBeGreaterThanOrEqual(floor)
  })
})

// A dialog's scrim is one dark navy in both themes, as the reference modal's
// backdrop is, so in light the white dialog stands off a darkened page
// rather than a white wash of it.
test("the scrim darkens the light page so a dialog's card stands off it", () => {
  const scrim = themes.light.get("scrim")
  const page = themes.light.get("background")
  const card = themes.light.get("card")
  if (scrim === undefined || page === undefined || card === undefined) {
    throw new Error("missing scrim, background or card")
  }
  expect(themes.dark.get("scrim")).toEqual(scrim)
  expect(contrast(toRgb(card), over(toRgb(scrim), toRgb(page), 0.7))).toBeGreaterThanOrEqual(3)
})

// The card sits a step above the page in dark, and the page is darker, so
// a card reads as raised with its hairline (HRW 5.1).
test("the dark page is darker than the dark card", () => {
  const page = themes.dark.get("background")
  const card = themes.dark.get("card")
  if (page === undefined || card === undefined) throw new Error("missing background or card")
  expect(luminance(toRgb(page))).toBeLessThan(luminance(toRgb(card)))
})
