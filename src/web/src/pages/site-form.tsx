import { useNavigate, useParams } from "@solidjs/router"
import { useMutation, useQuery, useQueryClient } from "@tanstack/solid-query"
import { createSignal, Match, Show, Switch, untrack } from "solid-js"
import { ApiError } from "~/api/client"
import { createSite, getSite, type SiteDraft, siteKey, sitesKey, updateSite } from "~/api/sites"
import type { Site } from "~/api/types"
import { Alert, AlertDescription, AlertTitle } from "~/components/primitives/alert"
import { buttonVariants } from "~/components/primitives/button"
import { Card, CardContent } from "~/components/primitives/card"
import { Input } from "~/components/primitives/input"
import { Skeleton } from "~/components/primitives/skeleton"
import { Textarea } from "~/components/primitives/textarea"
import { Button } from "~/components/ui/button"
import { FormField } from "~/components/ui/form-field"
import { LoadError } from "~/components/ui/load-error"

/** The form that adds a site. */
export function NewSitePage() {
  return (
    <>
      <h1 class="text-display font-semibold">Add site</h1>
      <SiteForm />
    </>
  )
}

/** The form that edits a saved site, seeded from it. */
export function EditSitePage() {
  const params = useParams<{ id: string }>()
  const siteId = () => Number(params.id)
  const site = useQuery(() => ({
    queryKey: siteKey(siteId()),
    queryFn: ({ queryKey }) => getSite(queryKey[1]),
  }))
  return (
    <>
      <h1 class="text-display font-semibold">Edit site</h1>
      <Switch>
        <Match when={site.isPending}>
          <Card role="status" aria-label="Loading the site" class="max-w-2xl gap-5 px-4">
            <Skeleton class="h-14 w-full" />
            <Skeleton class="h-32 w-full" />
          </Card>
        </Match>
        <Match when={site.isLoadingError}>
          <LoadError title="Site could not be loaded" query={site} />
        </Match>
        {/* A failed background refetch keeps the site the query holds, so
            the form, and what the owner typed in it, stays. */}
        <Match when={site.isSuccess || site.isRefetchError}>
          <SiteForm site={site.data} />
        </Match>
      </Switch>
    </>
  )
}

/** The URLs in the text area, one per line, trimmed, with blank lines left
 *  out, and the line number each one came from. */
function parseUrls(text: string): { urls: string[]; lines: number[] } {
  const urls: string[] = []
  const lines: number[] = []
  for (const [index, line] of text.split("\n").entries()) {
    const url = line.trim()
    if (url === "") continue
    urls.push(url)
    lines.push(index + 1)
  }
  return { urls, lines }
}

const urlKey = /^urls\[(\d+)\]$/

/**
 * The site's name and start URLs. Without a site it adds one, with one it
 * edits it. The draft lives in the inputs, uncontrolled, seeded once from
 * the saved site (HRW 6.12), so neither a refetch of the site nor a refusal's
 * errors overwrite what the owner typed. The server checks the site, and each
 * refusal shows next to its field: one URL's by the line it came from.
 */
function SiteForm(props: { site?: Site }) {
  const queryClient = useQueryClient()
  const navigate = useNavigate()
  // The line each URL of the last submit came from. The server names a bad
  // URL by its index in the list sent, and blank lines are not sent.
  const [sentLines, setSentLines] = createSignal<number[]>([])
  const save = useMutation(() => ({
    mutationFn: (request: { id: number | undefined; draft: SiteDraft }) =>
      request.id === undefined ? createSite(request.draft) : updateSite(request.id, request.draft),
    onSuccess: async (saved: Site) => {
      queryClient.setQueryData(siteKey(saved.id), saved)
      navigate(`/sites/${saved.id}`)
      await queryClient.invalidateQueries({ queryKey: sitesKey, exact: true })
    },
  }))

  const fields = () => (save.error instanceof ApiError ? save.error.fields : {})
  const nameErrors = () => {
    const message = fields().name
    return message === undefined ? [] : [message]
  }
  const urlErrors = () => {
    const found: { line: number; message: string }[] = []
    for (const [key, message] of Object.entries(fields())) {
      if (key === "urls") found.push({ line: 0, message })
      const index = urlKey.exec(key)?.[1]
      const line = index === undefined ? undefined : sentLines()[Number(index)]
      if (line !== undefined) found.push({ line, message: `Line ${line}: ${message}` })
    }
    return found.sort((a, b) => a.line - b.line).map((e) => e.message)
  }
  // A refusal that names no field, or a failure of another kind, shows above
  // the buttons.
  const formError = () =>
    save.isError && nameErrors().length === 0 && urlErrors().length === 0
      ? save.error?.message
      : undefined

  const submit = (event: SubmitEvent & { currentTarget: HTMLFormElement }) => {
    event.preventDefault()
    const form = new FormData(event.currentTarget)
    const text = (key: string) => {
      const value = form.get(key)
      return typeof value === "string" ? value : ""
    }
    const { urls, lines } = parseUrls(text("urls"))
    setSentLines(lines)
    save.mutate({ id: props.site?.id, draft: { name: text("name"), urls } })
  }

  return (
    <Card class="max-w-2xl">
      <CardContent>
        <form class="flex flex-col gap-5" onSubmit={submit} novalidate>
          <FormField label="Name" help="Up to 100 characters." errors={nameErrors()}>
            {(control) => (
              <Input
                {...control}
                name="name"
                autocomplete="off"
                defaultValue={untrack(() => props.site?.name ?? "")}
              />
            )}
          </FormField>
          <FormField
            label="Start URLs"
            help="One per line, http or https, up to 20. A scan reaches only the hosts of these URLs."
            errors={urlErrors()}
          >
            {(control) => (
              <Textarea
                {...control}
                name="urls"
                rows={6}
                spellcheck={false}
                autocomplete="off"
                class="font-mono"
                defaultValue={untrack(() => props.site?.urls.join("\n") ?? "")}
              />
            )}
          </FormField>
          <Show when={formError()}>
            {(message) => (
              <Alert variant="bad">
                <AlertTitle>Site not saved</AlertTitle>
                <AlertDescription class="first-letter:uppercase">{message()}</AlertDescription>
              </Alert>
            )}
          </Show>
          <div class="flex flex-wrap gap-2">
            <Button type="submit" busy={save.isPending}>
              {props.site === undefined ? "Add site" : "Save changes"}
            </Button>
            <a
              href={props.site === undefined ? "/" : `/sites/${props.site.id}`}
              class={buttonVariants({ variant: "ghost" })}
            >
              Cancel
            </a>
          </div>
        </form>
      </CardContent>
    </Card>
  )
}
