import { render, screen } from "@solidjs/testing-library"
import userEvent from "@testing-library/user-event"
import { expect, test } from "vitest"
import { ThemeControl } from "./theme-control"

test("the theme control is one labelled group that starts on the stored choice", () => {
  localStorage.setItem("outrider.theme", "light")
  render(() => <ThemeControl />)
  expect(screen.getByRole("radiogroup", { name: "Theme" })).toBeInTheDocument()
  expect(screen.getByRole("radio", { name: "Light" })).toBeChecked()
})

test("arrow keys move the theme choice and apply it", async () => {
  render(() => <ThemeControl />)
  const user = userEvent.setup()
  await user.tab()
  expect(screen.getByRole("radio", { name: "System" })).toHaveFocus()
  await user.keyboard("{ArrowRight}")
  expect(screen.getByRole("radio", { name: "Light" })).toBeChecked()
  await user.keyboard("{ArrowRight}")
  expect(screen.getByRole("radio", { name: "Dark" })).toBeChecked()
  expect(document.documentElement.classList.contains("dark")).toBe(true)
  expect(localStorage.getItem("outrider.theme")).toBe("dark")
})

test("the theme control takes one tab stop", async () => {
  render(() => <ThemeControl />)
  const user = userEvent.setup()
  await user.tab()
  await user.tab()
  expect(document.body).toHaveFocus()
})
