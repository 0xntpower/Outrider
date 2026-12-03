import { PageHeader } from "~/components/ui/page"
import { TextLink } from "~/components/ui/text-link"

/** Any address the router has no page for. The server answers every page
 *  route with the app, so this is where a mistyped address lands. */
export function NotFound() {
  return (
    <PageHeader
      title="Page not found"
      description={
        <>
          There is no page at this address. <TextLink href="/">Go to the sites list</TextLink>
        </>
      }
    />
  )
}
