import { render, screen, waitFor, within } from "@solidjs/testing-library"
import userEvent from "@testing-library/user-event"
import { expect, test, vi } from "vitest"
import { App } from "~/App"
import { stubApi } from "~/test/api"
import { expectTrail } from "~/test/trail"

/** Opens the connect page, with the rail's reads left unanswered. */
function open() {
  stubApi({})
  history.pushState(null, "", "/connect")
  render(() => <App />)
}

/** The command for the address the page was opened at. */
const command = () =>
  `claude mcp add --transport http --scope user outrider ${window.location.origin}/mcp`

/** The Claude Code section, once the page has rendered it. */
const claudeCode = () => screen.findByRole("region", { name: "Claude Code" })

test("the top bar and the title name the page, and it says what an agent may do", async () => {
  open()
  expect(
    await screen.findByRole("heading", { level: 1, name: "Connect an agent" }),
  ).toBeInTheDocument()
  await expectTrail([], "Connect an agent")
  expect(
    screen.getByText(
      "Your agent can do what this dashboard does except use sessions, and Outrider tells it to ask you before it starts an Attack scan.",
    ),
  ).toBeInTheDocument()
})

test("Claude Code's section gives the command for the address the page was opened at", async () => {
  open()
  const section = await claudeCode()
  expect(within(section).getByText(command())).toBeInTheDocument()
  expect(
    within(section).getByText("Run it once in a terminal on a machine that can open this page."),
  ).toBeInTheDocument()
})

test("Copy puts the command on the clipboard and says it is copied", async () => {
  open()
  const user = userEvent.setup()
  const section = await claudeCode()
  const copy = within(section).getByRole("button", { name: "Copy the Claude Code command" })
  expect(copy).toHaveTextContent(/^Copy$/)
  expect(within(section).getByRole("status")).toBeEmptyDOMElement()
  await user.click(copy)
  expect(await navigator.clipboard.readText()).toBe(command())
  await waitFor(() => expect(copy).toHaveTextContent(/^Copied$/))
  expect(copy).toHaveAccessibleName("Copied the Claude Code command")
  expect(within(section).getByRole("status")).toHaveTextContent("Copied")
  expect(screen.queryByRole("alert")).not.toBeInTheDocument()
})

test("a copy the browser refuses says so and how to copy the command instead", async () => {
  open()
  const user = userEvent.setup()
  vi.spyOn(navigator.clipboard, "writeText").mockRejectedValue(
    new DOMException("Write permission denied.", "NotAllowedError"),
  )
  const section = await claudeCode()
  const copy = within(section).getByRole("button", { name: "Copy the Claude Code command" })
  await user.click(copy)
  const alert = await within(section).findByRole("alert")
  expect(within(alert).getByText("The browser refused the copy")).toBeInTheDocument()
  expect(within(alert).getByText("Select the command and copy it.")).toBeInTheDocument()
  expect(copy).toHaveTextContent(/^Copy$/)
  expect(within(section).getByRole("status")).toBeEmptyDOMElement()
})
