import { render, screen } from "@solidjs/testing-library"
import userEvent from "@testing-library/user-event"
import { expect, test } from "vitest"
import { createThemeChoice } from "~/theme"
import { ThemeControl } from "./theme-control"

/** The control as the chrome wires it, on the stored choice. */
function renderControl() {
  const [theme, choose] = createThemeChoice()
  render(() => <ThemeControl theme={theme()} onChange={choose} />)
}

test("the theme control is one labelled group that starts on the stored choice", () => {
  localStorage.setItem("outrider.theme", "light")
  renderControl()
  expect(screen.getByRole("radiogroup", { name: "Theme" })).toBeInTheDocument()
  expect(screen.getByRole("radio", { name: "Light" })).toBeChecked()
})

test("arrow keys move the theme choice and apply it", async () => {
  renderControl()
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
  renderControl()
  const user = userEvent.setup()
  await user.tab()
  await user.tab()
  expect(document.body).toHaveFocus()
})
