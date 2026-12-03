import { expect, test } from "vitest"
import { cn } from "./utils"

test("cn keeps a type step beside a text colour", () => {
  expect(cn("text-data", "text-muted-foreground")).toBe("text-data text-muted-foreground")
})

test("cn lets a later type step replace an earlier one", () => {
  expect(cn("text-data", "text-title")).toBe("text-title")
})

test("cn lets a later radius step replace an earlier one", () => {
  expect(cn("rounded-lg", "rounded-card")).toBe("rounded-card")
  expect(cn("rounded-chip", "rounded-md")).toBe("rounded-md")
})
