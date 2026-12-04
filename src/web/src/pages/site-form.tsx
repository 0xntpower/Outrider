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
import { PageHeader } from "~/components/ui/page"
import { PageTrail, sitesCrumb } from "~/components/ui/page-trail"

/** The form that adds a site, in the narrow column a form takes. */
export function NewSitePage() {
  return (
    <div class="mx-auto flex w-full max-w-3xl flex-col gap-6">
      <PageTrail crumbs={[sitesCrumb, { label: "Add site" }]} />
      <PageHeader title="Add site" />
      <SiteForm />
    </div>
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
    <div class="mx-auto flex w-full max-w-3xl flex-col gap-6">
      <PageHeader title="Edit site" />
      <Switch>
        <Match when={site.isPending}>
          <PageTrail crumbs={[sitesCrumb, { label: "Edit site" }]} />
          <Card
            role="status"
            aria-label="Loading the site"
            class="gap-5 px-6 max-sm:[--card-spacing:--spacing(4)]"
          >
            <Skeleton class="h-14 w-full" />
            <Skeleton class="h-32 w-full" />
          </Card>
        </Match>
        <Match when={site.isLoadingError}>
          <PageTrail crumbs={[sitesCrumb, { label: "Edit site" }]} />
          <LoadError title="Site could not be loaded" query={site} />
        </Match>
        {/* A failed background refetch keeps the site the query holds, so
            the form, and what the owner typed in it, stays. */}
        <Match when={site.isSuccess || site.isRefetchError}>
          <PageTrail
            crumbs={[
              sitesCrumb,
              { label: site.data.name, href: `/sites/${site.data.id}` },
              { label: "Edit site" },
            ]}
          />
          <SiteForm site={site.data} />
        </Match>
      </Switch>
    </div>
  )
}

/** A start URL as the form sends it, and the line of the text area it came
 *  from. */
type SentUrl = { url: string; line: number }

/** The URLs in the text area, one per line, trimmed, with blank lines left
 *  out. */
function parseUrls(text: string): SentUrl[] {
  const sent: SentUrl[] = []
  for (const [index, line] of text.split("\n").entries()) {
    const url = line.trim()
    if (url !== "") sent.push({ url, line: index + 1 })
  }
  return sent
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
  // The URLs of the last submit with their lines. The server names a bad URL
  // by its index in the list sent, and blank lines are not sent. An error
  // quotes the URL beside its line, since a long URL wraps onto more than one
  // row of the text area.
  const [sent, setSent] = createSignal<SentUrl[]>([])
  const save = useMutation(() => ({
    mutationFn: (request: { id: number | undefined; draft: SiteDraft }) =>
      request.id === undefined ? createSite(request.draft) : updateSite(request.id, request.draft),
    onSuccess: (saved: Site) => {
      queryClient.setQueryData(siteKey(saved.id), saved)
      navigate(`/sites/${saved.id}`)
      // Not awaited. The mutation runs as a Solid action, and the navigation
      // above lands when the action ends, so awaiting the list's read would
      // hold the saved site's page until the list answers.
      void queryClient.invalidateQueries({ queryKey: sitesKey, exact: true })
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
      const url = index === undefined ? undefined : sent()[Number(index)]
      if (url !== undefined) {
        found.push({ line: url.line, message: `Line ${url.line}, ${url.url}: ${message}` })
      }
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
    const urls = parseUrls(text("urls"))
    setSent(urls)
    save.mutate({
      id: props.site?.id,
      draft: { name: text("name"), urls: urls.map((u) => u.url) },
    })
  }

  return (
    // The card's dense padding below sm, so a phone keeps the field's width.
    <Card class="max-sm:[--card-spacing:--spacing(4)]">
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
                // The enumerated value: in Solid, false removes the attribute,
                // which leaves spellcheck on.
                spellcheck="false"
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
