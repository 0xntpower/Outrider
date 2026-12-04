import { expect, test } from "vitest"

// Every source file but the tests, which spell out the patterns they ban.
const sources = import.meta.glob<string>(
  ["./**/*.{ts,tsx,css}", "!./**/*.test.{ts,tsx}", "!./test/**"],
  { query: "?raw", import: "default", eager: true },
)

const tokenLayer = "./styles.css"
const primitives = "./components/primitives/"

/** The stylesheet without the theme blocks and the @theme inline mapping, the
 *  only places a colour value may appear (HRW 3.6). */
function outsideTheTokens(path: string, text: string): string {
  if (path !== tokenLayer) return text
  return text.replace(/(?:^|\n)(?::root|\.dark|@theme inline)\s*\{[^}]*\}/g, "\n")
}

type Rule = {
  name: string
  offends: (line: string) => boolean
  applies?: (path: string) => boolean
}

const matches = (pattern: RegExp) => (line: string) => pattern.test(line)

// rounded-<size> or rounded-<side or corner>-<size>, with a size on the ladder:
// chip 4px, md 6px, lg 8px, card 14px and full (HRW 3.4).
const ladder =
  /^rounded(?:-(?:t|r|b|l|s|e|tl|tr|br|bl|ss|se|ee|es))?-(?:chip|md|lg|card|full|none)$/

const rules: Rule[] = [
  {
    name: "a radius off the ladder (HRW 3.4)",
    offends: (line) =>
      (line.match(/\brounded[\w[\]().,-]*/g) ?? []).some((token) => !ladder.test(token)),
  },
  {
    name: "a transition without named properties (HRW 9.2)",
    offends: matches(/\btransition-all\b|transition:\s*all\b|will-change:\s*all\b/),
  },
  {
    name: "a Tailwind default type size (HRW 3.5)",
    offends: matches(/\btext-(?:xs|sm|base|lg|[2-9]?xl|\[\d[^\]]*\])(?![\w-])/),
  },
  {
    name: "a colour value outside the token layer (HRW 3.6)",
    offends: matches(/#[\da-fA-F]{3,8}\b|\b(?:rgba?|hsla?|oklch|oklab)\(/),
  },
  { name: "a style attribute (HRW 3.7)", offends: matches(/\bstyle=/) },
  {
    name: "a dark: utility in application code (HRW 4.2)",
    offends: matches(/\bdark:/),
    applies: (path) => !path.startsWith(primitives) && path !== tokenLayer,
  },
]

test("the style guard reads the source tree", () => {
  expect(Object.keys(sources)).toContain("./App.tsx")
  expect(Object.keys(sources)).toContain(tokenLayer)
})

test.each(rules)("no source file has $name", ({ offends, applies }) => {
  const offenders = Object.entries(sources)
    .filter(([path]) => applies?.(path) ?? true)
    .flatMap(([path, text]) =>
      outsideTheTokens(path, text)
        .split("\n")
        .flatMap((line, index) => (offends(line) ? [`${path}:${index + 1}: ${line.trim()}`] : [])),
    )
  expect(offenders).toEqual([])
})
