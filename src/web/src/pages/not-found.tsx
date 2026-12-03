/** Any address the router has no page for. The server answers every page
 *  route with the app, so this is where a mistyped address lands. */
export function NotFound() {
  return (
    <div class="flex flex-col gap-1">
      <h1 class="text-display font-semibold">Page not found</h1>
      <p class="max-w-prose text-muted-foreground">
        There is no page at this address.{" "}
        <a href="/" class="text-primary underline underline-offset-4">
          Go to the sites list
        </a>
      </p>
    </div>
  )
}
