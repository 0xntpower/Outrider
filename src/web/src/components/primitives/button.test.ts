import { expect, test } from "vitest"
import { buttonVariants } from "./button"

// A link styled as a button takes buttonVariants' classes as they come, with
// no cn of its own. Two border colours on one element fall to stylesheet
// order, where the base's border-transparent wins.
test("buttonVariants keeps the outline border over the base's transparent one", () => {
  const classes = buttonVariants({ variant: "outline" }).split(" ")
  expect(classes).toContain("border-border")
  expect(classes).not.toContain("border-transparent")
})
