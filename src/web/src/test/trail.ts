import { screen, waitFor, within } from "@solidjs/testing-library"
import { expect } from "vitest"

/** The top bar's breadcrumb trail. */
export const trail = () => screen.getByRole("navigation", { name: "Breadcrumb" })

/**
 * Waits for the top bar's trail to end at current, the page itself, which is
 * no link and is marked the current page, and checks the crumbs before it:
 * each a link, as [name, href], in order, once a name the page loads has
 * landed.
 */
export async function expectTrail(parents: [string, string][], current: string): Promise<void> {
  const here = await within(trail()).findByText(current)
  expect(here).toHaveAttribute("aria-current", "page")
  expect(here.closest("a")).toBeNull()
  const crumbs = within(trail()).getAllByRole("listitem")
  expect(crumbs.at(-1)).toContainElement(here)
  await waitFor(() => {
    const links = within(trail()).queryAllByRole("link")
    expect(links.map((link) => [link.textContent, link.getAttribute("href")])).toEqual(parents)
  })
}
