import { useNavigate, useParams } from "@solidjs/router"
import { useMutation, useQuery, useQueryClient } from "@tanstack/solid-query"
import { createSignal, createUniqueId, Match, onCleanup, Show, Switch } from "solid-js"
import { levelNames, listSiteScans, routeNames, type SessionHeader, startScan } from "~/api/scans"
import { getSite, siteKey, siteScansKey } from "~/api/sites"
import type { Level, Route, Scan, Site } from "~/api/types"
import { Alert, AlertDescription, AlertTitle } from "~/components/primitives/alert"
import { buttonVariants } from "~/components/primitives/button"
import { Card, CardContent } from "~/components/primitives/card"
import { Checkbox } from "~/components/primitives/checkbox"
import {
  Field,
  FieldContent,
  FieldDescription,
  FieldLabel,
  FieldTitle,
} from "~/components/primitives/field"
import { RadioGroup, RadioGroupItem } from "~/components/primitives/radio-group"
import { Skeleton } from "~/components/primitives/skeleton"
import { Textarea } from "~/components/primitives/textarea"
import { Button } from "~/components/ui/button"
import { FormField } from "~/components/ui/form-field"
import { LoadError } from "~/components/ui/load-error"
import { PageHeader } from "~/components/ui/page"
import { PageTrail, sitesCrumb } from "~/components/ui/page-trail"

/** The form that starts a scan of a site, in the narrow column a form
 *  takes. */
export function NewScanPage() {
  const params = useParams<{ id: string }>()
  const siteId = () => Number(params.id)
  const site = useQuery(() => ({
    queryKey: siteKey(siteId()),
    queryFn: ({ queryKey }) => getSite(queryKey[1]),
  }))
  return (
    <div class="mx-auto flex w-full max-w-3xl flex-col gap-6">
      <Switch>
        <Match when={site.isPending}>
          <PageTrail crumbs={[sitesCrumb]} />
          <div role="status" aria-label="Loading the site" class="flex flex-col gap-6">
            <Skeleton class="h-6 w-48" />
            <Card class="gap-5 px-6 max-sm:[--card-spacing:--spacing(4)]">
              <Skeleton class="h-20 w-full" />
              <Skeleton class="h-24 w-full" />
            </Card>
          </div>
        </Match>
        <Match when={site.isLoadingError}>
          <PageTrail crumbs={[sitesCrumb, { label: "Start a scan" }]} />
          <PageHeader title="Start a scan" />
          <LoadError title="Site could not be loaded" query={site} />
        </Match>
        {/* A failed background refetch keeps the site the query holds, so the
            form, and what the owner typed in it, stays. */}
        <Match when={site.isSuccess || site.isRefetchError}>
          <PageTrail
            crumbs={[
              sitesCrumb,
              { label: site.data.name, href: `/sites/${site.data.id}` },
              { label: "Start a scan" },
            ]}
          />
          <PageHeader
            title="Start a scan"
            description={
              <>
                The scan reaches only{" "}
                <span class="font-mono wrap-anywhere">{site.data.hosts.join(", ")}</span>.
              </>
            }
          />
          <ScanForm site={site.data} />
        </Match>
      </Switch>
    </div>
  )
}

/** The session's headers, one per line as Name: value, both sides trimmed
 *  and blank lines left out, or what is wrong with the first line that has
 *  no colon. A value keeps every colon after the first. The server checks
 *  the rest, and counts headers the same way. The error names the header by
 *  its number and never quotes it, since the line may hold the session. */
function parseSession(text: string): { headers: SessionHeader[] } | { error: string } {
  const headers: SessionHeader[] = []
  for (const line of text.split("\n")) {
    if (line.trim() === "") continue
    const colon = line.indexOf(":")
    if (colon < 0) {
      return {
        error: `Header ${headers.length + 1} has no colon. Write each header as Name: value.`,
      }
    }
    headers.push({ name: line.slice(0, colon).trim(), value: line.slice(colon + 1).trim() })
  }
  return { headers }
}

/**
 * The scan's level and route, the owner's word that the site's owner agreed
 * to an attack scan, and the optional session.
 *
 * The session is a credential, so it lives only in its text area: never in a
 * signal, the query or mutation cache, the address or storage. The text area
 * has no name, so no form submission carries it. The submit checks its lines,
 * and the start's mutationFn reads it from the field to send it, so it is
 * never the mutation's variables, which the mutation cache keeps. Once the
 * scan has started the field is cleared, and so it is when the form goes,
 * since a refused start's mutation stays cached for minutes, and its
 * mutationFn with it, which holds the field.
 *
 * A scan through Tor takes no session, since a Tor exit could read it. Through
 * Tor the field is disabled and keeps its text for a change back to Direct,
 * and neither the submit nor the mutationFn reads it.
 */
function ScanForm(props: { site: Site }) {
  const queryClient = useQueryClient()
  const navigate = useNavigate()
  const levelId = createUniqueId()
  const routeId = createUniqueId()
  const linkId = createUniqueId()
  const agreedId = createUniqueId()
  const [level, setLevel] = createSignal<Level>("safe")
  const [route, setRoute] = createSignal<Route>("direct")
  const [agreed, setAgreed] = createSignal(false)
  // The site's scans, for the line that says a site which sees scans of both
  // routes can link them.
  const scans = useQuery(() => ({
    queryKey: siteScansKey(props.site.id),
    queryFn: ({ queryKey }) => listSiteScans(queryKey[1]),
  }))
  const linkable = () =>
    (scans.isSuccess || scans.isRefetchError) && scans.data.some((scan) => scan.route !== route())
  // What is wrong with the session before it is sent. It names a header by
  // its number alone. Through Tor the session is not sent, so nothing is wrong
  // with it.
  const [sessionError, setSessionError] = createSignal<string>()
  const sessionErrors = () => {
    const error = sessionError()
    return error === undefined || route() === "tor" ? [] : [error]
  }
  let sessionField: HTMLTextAreaElement | undefined
  onCleanup(() => {
    if (sessionField !== undefined) sessionField.value = ""
  })
  // The session a scan on the chosen route sends, from the field.
  const sessionFor = (chosen: Route): ReturnType<typeof parseSession> =>
    chosen === "tor" ? { headers: [] } : parseSession(sessionField?.value ?? "")
  const start = useMutation(() => ({
    mutationFn: (request: {
      siteId: number
      level: Level
      route: Route
      confirmAttack: boolean
    }) => {
      // The submit checked these lines a moment ago, so this throws only if
      // the field changed since.
      const session = sessionFor(request.route)
      if ("error" in session) throw new Error(session.error)
      return startScan(request.siteId, {
        level: request.level,
        route: request.route,
        confirm_attack: request.confirmAttack,
        headers: session.headers,
      })
    },
    onSuccess: async (scan: Scan) => {
      if (sessionField !== undefined) sessionField.value = ""
      navigate(`/scans/${scan.id}`)
      await queryClient.invalidateQueries({ queryKey: siteScansKey(scan.site_id), exact: true })
    },
  }))

  const submit = (event: SubmitEvent) => {
    event.preventDefault()
    const session = sessionFor(route())
    if ("error" in session) {
      // A refusal from the server is about the text as it was sent.
      start.reset()
      setSessionError(session.error)
      return
    }
    setSessionError(undefined)
    // A refusal shows above the buttons, through start.error, and the session
    // stays in its field for the owner to correct.
    start.mutate({
      siteId: props.site.id,
      level: level(),
      route: route(),
      confirmAttack: level() === "attack" && agreed(),
    })
  }

  return (
    // The card's dense padding below sm, so a phone gives the attack warning
    // and the fields their width.
    <Card class="max-sm:[--card-spacing:--spacing(4)]">
      <CardContent>
        <form class="flex flex-col gap-5" onSubmit={submit} novalidate>
          <div class="flex flex-col gap-2">
            <span id={levelId} class="font-medium text-secondary-foreground">
              Level
            </span>
            <RadioGroup
              aria-labelledby={levelId}
              value={level()}
              onValueChange={(value) => setLevel(value === "attack" ? "attack" : "safe")}
              class="md:grid-cols-2"
            >
              <Choice
                value="safe"
                title={levelNames.safe}
                description="Crawling, passive checks, the nuclei templates not tagged intrusive, the TLS setup, and common paths guessed from a wordlist."
              />
              {/* Through Tor feroxbuster keeps Safe's wordlist at Attack too
                  (scan/limits.go), so only the direct route gets the larger one. */}
              <Choice
                value="attack"
                title={levelNames.attack}
                description={
                  route() === "tor"
                    ? "Everything in Safe, plus attack payloads such as injection and XSS. Through Tor, feroxbuster keeps Safe's wordlist and searches each directory it finds."
                    : "Everything in Safe, plus attack payloads such as injection and XSS, and a larger wordlist that also searches each directory it finds."
                }
              />
            </RadioGroup>
          </div>
          <Show when={level() === "attack"}>
            <Alert variant="warn">
              <AlertTitle>An attack scan changes the site</AlertTitle>
              <AlertDescription>
                It submits the site's forms with attack payloads, so it can send email and create
                records such as accounts or orders.
              </AlertDescription>
            </Alert>
            <Field orientation="horizontal" class="pointer-coarse:min-h-11">
              <Checkbox
                id={agreedId}
                checked={agreed()}
                onCheckedChange={(checked) => setAgreed(checked === true)}
              />
              <FieldLabel for={agreedId}>The site's owner agreed to this attack scan</FieldLabel>
            </Field>
          </Show>
          <div class="flex flex-col gap-2">
            <span id={routeId} class="font-medium text-secondary-foreground">
              Route
            </span>
            {/* The line about linking routes sits in a live region that is
                always there, since a screen reader reads a change only in a
                region already in the page. The line's margin spaces it, not
                the column's gap, so the empty region adds no space. */}
            <div>
              <RadioGroup
                aria-labelledby={routeId}
                aria-describedby={linkable() ? linkId : undefined}
                value={route()}
                onValueChange={(value) => {
                  setRoute(value === "tor" ? "tor" : "direct")
                  // A refusal is about the start on the route it was sent with,
                  // and Tor's says to scan directly. A start in flight keeps its
                  // busy button.
                  if (start.isError) start.reset()
                }}
                class="md:grid-cols-2"
              >
                <Choice
                  value="direct"
                  title={routeNames.direct}
                  description="From this server's own address."
                />
                <Choice
                  value="tor"
                  title={routeNames.tor}
                  description="From Tor exits, so the site never sees this server's address. The site sees a Tor exit and can tell a scanner from a person."
                />
              </RadioGroup>
              <div aria-live="polite">
                <Show when={linkable()}>
                  <p id={linkId} class="mt-2 text-muted-foreground">
                    {`${route() === "tor" ? "This site has direct scans." : "This site has scans through Tor."} A site that sees both can link them to this one by their pattern.`}
                  </p>
                </Show>
              </div>
            </div>
            {/* The scans decide only the line above, so a failed read is a
                quiet line with its retry, not an alert over the form. */}
            <Show when={scans.isLoadingError}>
              <p class="flex flex-wrap items-center gap-x-2 text-muted-foreground">
                Could not check this site's earlier scans.
                <Button
                  variant="ghost"
                  size="sm"
                  busy={scans.fetchStatus === "fetching"}
                  onClick={() => scans.refetch()}
                >
                  Retry
                </Button>
              </p>
            </Show>
          </div>
          <Show when={route() === "tor"}>
            <Alert variant="warn">
              <AlertDescription class="text-foreground">
                Through Tor a scan takes hours, and many sites block or challenge Tor, which
                Outrider will report.
              </AlertDescription>
            </Alert>
          </Show>
          <FormField
            label="Session (optional)"
            help={
              route() === "tor"
                ? "A scan through Tor takes no session. A Tor exit could read it, and it names your account."
                : "Headers from your logged-in browser, such as Cookie, one Name: value per line, with no name twice and no # in a value. A scan with a session runs over HTTPS only, and Outrider forgets the session when the scan ends."
            }
            errors={sessionErrors()}
          >
            {(control) => (
              <Textarea
                {...control}
                ref={sessionField}
                disabled={route() === "tor"}
                rows={4}
                autocomplete="off"
                autocapitalize="off"
                // The enumerated value: in Solid, false removes the attribute,
                // which leaves spellcheck on.
                spellcheck="false"
                class="font-mono"
              />
            )}
          </FormField>
          <Show when={start.isError}>
            <Alert variant="bad">
              <AlertTitle>Scan not started</AlertTitle>
              <AlertDescription class="first-letter:uppercase">
                {start.error?.message}
              </AlertDescription>
            </Alert>
          </Show>
          <div class="flex flex-wrap gap-2">
            <Button type="submit" busy={start.isPending}>
              Start scan
            </Button>
            <a href={`/sites/${props.site.id}`} class={buttonVariants({ variant: "ghost" })}>
              Cancel
            </a>
          </div>
        </form>
      </CardContent>
    </Card>
  )
}

/** One choice as a card in a radio group: the radio is named by the title
 *  and described by the description. */
function Choice(props: { value: Level | Route; title: string; description: string }) {
  const id = createUniqueId()
  return (
    <FieldLabel for={`${id}-radio`}>
      <Field orientation="horizontal">
        <FieldContent>
          <FieldTitle id={`${id}-title`}>{props.title}</FieldTitle>
          <FieldDescription id={`${id}-description`}>{props.description}</FieldDescription>
        </FieldContent>
        <RadioGroupItem
          id={`${id}-radio`}
          value={props.value}
          aria-labelledby={`${id}-title`}
          aria-describedby={`${id}-description`}
        />
      </Field>
    </FieldLabel>
  )
}
