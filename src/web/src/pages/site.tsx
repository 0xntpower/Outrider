import { Pencil, Radar, Trash2 } from "@lucide/solid"
import { useNavigate, useParams } from "@solidjs/router"
import { useMutation, useQuery, useQueryClient } from "@tanstack/solid-query"
import { createUniqueId, For, Match, Repeat, Show, Switch } from "solid-js"
import { levelNames, listSiteScans, scanEnded } from "~/api/scans"
import { deleteSite, getSite, siteKey, siteScansKey, sitesKey } from "~/api/sites"
import type { Scan, Site } from "~/api/types"
import { Alert, AlertDescription, AlertTitle } from "~/components/primitives/alert"
import {
  AlertDialog,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogTrigger,
} from "~/components/primitives/alert-dialog"
import { buttonVariants, Button as PrimitiveButton } from "~/components/primitives/button"
import { Card, CardContent } from "~/components/primitives/card"
import { Skeleton } from "~/components/primitives/skeleton"
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "~/components/primitives/table"
import { BackLink } from "~/components/ui/back-link"
import { Button } from "~/components/ui/button"
import { Findings } from "~/components/ui/findings"
import { LoadError } from "~/components/ui/load-error"
import { ScanStatusBadge } from "~/components/ui/status-badge"
import { Time } from "~/components/ui/time"

/** One site: its start URLs and scope, its scans, the findings of its latest
 *  completed scan, starting a scan, and editing and deleting the site. */
export function SitePage() {
  const params = useParams<{ id: string }>()
  const siteId = () => Number(params.id)
  const site = useQuery(() => ({
    queryKey: siteKey(siteId()),
    queryFn: ({ queryKey }) => getSite(queryKey[1]),
  }))
  return (
    <>
      <BackLink href="/">Sites</BackLink>
      <Switch>
        <Match when={site.isPending}>
          <div role="status" aria-label="Loading the site" class="flex flex-col gap-6">
            <Skeleton class="h-8 w-48" />
            <Card class="gap-3 px-4">
              <Skeleton class="h-5 w-2/3" />
              <Skeleton class="h-5 w-1/2" />
            </Card>
          </div>
        </Match>
        <Match when={site.isLoadingError}>
          <LoadError title="Site could not be loaded" query={site} />
        </Match>
        {/* A failed background refetch keeps the site the query holds, and
            with it the page and an open delete dialog. */}
        <Match when={site.isSuccess || site.isRefetchError}>
          <div class="flex flex-wrap items-start justify-between gap-4">
            <h1 class="min-w-0 text-display font-semibold wrap-break-word">{site.data.name}</h1>
            <div class="flex flex-wrap gap-2">
              <a href={`/sites/${site.data.id}/scans/new`} class={buttonVariants()}>
                <Radar aria-hidden="true" />
                Start a scan
              </a>
              <a
                href={`/sites/${site.data.id}/edit`}
                class={buttonVariants({ variant: "outline" })}
              >
                <Pencil aria-hidden="true" />
                Edit site
              </a>
              <DeleteSite site={site.data} />
            </div>
          </div>
          <SiteDetails site={site.data} />
          <SiteScans siteId={site.data.id} />
        </Match>
      </Switch>
    </>
  )
}

function SiteDetails(props: { site: Site }) {
  return (
    <Card>
      <CardContent>
        <dl class="grid gap-x-8 gap-y-4 md:grid-cols-3">
          <div class="flex min-w-0 flex-col gap-1 md:col-span-3">
            <dt class="text-mini text-muted-foreground">Start URLs</dt>
            <dd>
              <ul class="flex flex-col gap-0.5 font-mono text-data">
                <For each={props.site.urls}>{(url) => <li class="wrap-break-word">{url}</li>}</For>
              </ul>
            </dd>
          </div>
          <div class="flex min-w-0 flex-col gap-1 md:col-span-2">
            <dt class="text-mini text-muted-foreground">Hosts in scope</dt>
            <dd class="font-mono text-data wrap-break-word">{props.site.hosts.join(", ")}</dd>
          </div>
          <div class="flex flex-col gap-1">
            <dt class="text-mini text-muted-foreground">Added</dt>
            <dd class="text-data">
              <Time value={props.site.created_at} withTime />
            </dd>
          </div>
        </dl>
      </CardContent>
    </Card>
  )
}

/** The site's scans, newest first, each linked to its page, then the
 *  findings of the latest completed one. The list is polled every 5 s while a
 *  scan in it has not ended. */
function SiteScans(props: { siteId: number }) {
  const scans = useQuery(() => ({
    queryKey: siteScansKey(props.siteId),
    queryFn: ({ queryKey }) => listSiteScans(queryKey[1]),
    refetchInterval: (query) =>
      query.state.data?.some((scan) => !scanEnded(scan.status)) === true ? 5000 : false,
  }))
  return (
    <>
      <section class="flex flex-col gap-3">
        <h2 class="text-title font-semibold">Scans</h2>
        {/* A failed poll keeps the scans the query holds, whose statuses may
            then be out of date. */}
        <Show when={scans.isRefetchError}>
          <LoadError variant="warn" title="Scans could not be refreshed" query={scans} />
        </Show>
        <Switch>
          <Match when={scans.isPending}>
            <Card role="status" aria-label="Loading scans" class="gap-4 px-4">
              <Repeat count={2}>
                {() => (
                  <div class="flex gap-4">
                    <Skeleton class="h-5 w-36" />
                    <Skeleton class="h-5 flex-1" />
                    <Skeleton class="h-5 w-20" />
                  </div>
                )}
              </Repeat>
            </Card>
          </Match>
          <Match when={scans.isLoadingError}>
            <LoadError title="Scans could not be loaded" query={scans} />
          </Match>
          {/* A failed background refetch keeps the scans the query holds. */}
          <Match when={(scans.isSuccess || scans.isRefetchError) && scans.data.length === 0}>
            <Card class="px-4">
              <p class="text-muted-foreground">
                No scans of this site yet. Start a scan to check it.
              </p>
            </Card>
          </Match>
          <Match when={scans.isSuccess || scans.isRefetchError}>
            <Card class="px-2 py-1">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Queued</TableHead>
                    <TableHead>Level</TableHead>
                    <TableHead>Session</TableHead>
                    <TableHead>Status</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  <For each={scans.data} keyed={(scan) => scan.id}>
                    {(scan) => (
                      <TableRow class="max-md:grid-cols-2">
                        <TableCell data-label="Queued" class="whitespace-nowrap">
                          <a
                            href={`/scans/${scan().id}`}
                            class="font-medium underline-offset-4 hover:underline"
                          >
                            <Time value={scan().queued_at} withTime />
                          </a>
                        </TableCell>
                        <TableCell data-label="Level" class="whitespace-nowrap">
                          {levelNames[scan().level]}
                        </TableCell>
                        <TableCell data-label="Session" class="whitespace-nowrap">
                          {scan().has_session ? "Yes" : "No"}
                        </TableCell>
                        <TableCell data-label="Status" class="whitespace-nowrap">
                          <ScanStatusBadge status={scan().status} />
                        </TableCell>
                      </TableRow>
                    )}
                  </For>
                </TableBody>
              </Table>
            </Card>
          </Match>
        </Switch>
      </section>
      <Show when={scans.isSuccess || scans.isRefetchError}>
        <SiteFindings scans={scans.data} />
      </Show>
    </>
  )
}

/** The findings of the latest completed scan in scans, the site's scans
 *  newest first, or where they will show while no scan has completed. */
function SiteFindings(props: { scans: Scan[] }) {
  const headingId = createUniqueId()
  const latest = () => props.scans.find((scan) => scan.status === "completed")
  return (
    <Show
      when={latest()}
      fallback={
        <section aria-labelledby={headingId} class="flex flex-col gap-3">
          <h2 id={headingId} class="text-title font-semibold">
            Findings
          </h2>
          <Card class="px-4">
            <p class="text-muted-foreground">
              No scan of this site has completed yet. Its findings show here once one does.
            </p>
          </Card>
        </section>
      }
    >
      {(scan) => (
        <Findings scan={scan()}>
          <p class="text-muted-foreground">
            From the{" "}
            <a
              href={`/scans/${scan().id}`}
              class="underline underline-offset-4 hover:text-foreground"
            >
              latest completed scan
            </a>
            , queued <Time value={scan().queued_at} withTime />.
          </p>
        </Findings>
      )}
    </Show>
  )
}

/** The delete button and its confirmation. The dialog stays open on a
 *  refusal, such as a scan still queued or running, and says why. */
function DeleteSite(props: { site: Site }) {
  const queryClient = useQueryClient()
  const navigate = useNavigate()
  const remove = useMutation(() => ({
    mutationFn: deleteSite,
    onSuccess: async (_: undefined, id: number) => {
      // Away first, so the page's own query of the site is not refetched
      // into a 404 on its way out.
      navigate("/")
      queryClient.removeQueries({ queryKey: siteKey(id) })
      await queryClient.invalidateQueries({ queryKey: sitesKey, exact: true })
    },
  }))
  return (
    <AlertDialog
      onOpenChange={(open) => {
        if (open) remove.reset()
      }}
    >
      <AlertDialogTrigger
        render={(trigger) => <PrimitiveButton {...trigger} variant="destructive" />}
      >
        <Trash2 aria-hidden="true" />
        Delete site
      </AlertDialogTrigger>
      <AlertDialogContent>
        <AlertDialogHeader>
          {/* The dialog's header is a grid, which sizes to min-content, so a name
              without a break point needs wrap-anywhere to wrap. */}
          <AlertDialogTitle class="wrap-anywhere">Delete {props.site.name}?</AlertDialogTitle>
          <AlertDialogDescription>
            Its scans, findings and dismissals are deleted with it. This cannot be undone.
          </AlertDialogDescription>
        </AlertDialogHeader>
        <Show when={remove.isError}>
          <Alert variant="bad">
            <AlertTitle>Site not deleted</AlertTitle>
            <AlertDescription class="first-letter:uppercase">
              {remove.error?.message}
            </AlertDescription>
          </Alert>
        </Show>
        <AlertDialogFooter>
          <AlertDialogCancel>Cancel</AlertDialogCancel>
          <Button
            variant="destructive"
            busy={remove.isPending}
            onClick={() => remove.mutate(props.site.id)}
          >
            Delete site
          </Button>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  )
}
