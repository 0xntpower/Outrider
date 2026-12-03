import { expect, test } from "vitest"
import { buttonVariants } from "./button"

// A link styled as a button takes buttonVariants' classes as they come, with
// no cn of its own. Two border colours on one element fall to stylesheet
// order, where the base's border-transparent wins.
test("buttonVariants keeps the destructive border over the base's transparent one", () => {
  const classes = buttonVariants({ variant: "destructive" }).split(" ")
  expect(classes).toContain("border-destructive/40")
  expect(classes).not.toContain("border-transparent")
})
