import { PageHeader } from "~/components/ui/page"

/** Any address the router has no page for. The server answers every page
 *  route with the app, so this is where a mistyped address lands. */
export function NotFound() {
  return (
    <PageHeader
      title="Page not found"
      description={
        <>
          There is no page at this address.{" "}
          <a
            href="/"
            class="text-primary underline decoration-primary/40 underline-offset-2 transition-colors hover:decoration-current"
          >
            Go to the sites list
          </a>
        </>
      }
    />
  )
}
