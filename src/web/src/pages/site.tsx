import { Pencil, Radar, Trash2 } from "@lucide/solid"
import { useNavigate, useParams } from "@solidjs/router"
import { useMutation, useQuery, useQueryClient } from "@tanstack/solid-query"
import { For, Match, Repeat, Show, Switch } from "solid-js"
import { getScan, listSiteScans, routeNames, scanEnded, scanKey } from "~/api/scans"
import { deleteSite, getSite, siteKey, siteScansKey, sitesKey } from "~/api/sites"
import type { RunState, Scan, Site } from "~/api/types"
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
import { Button } from "~/components/ui/button"
import { CertificateChanged } from "~/components/ui/certificate-changed"
import { Findings } from "~/components/ui/findings"
import { LoadError } from "~/components/ui/load-error"
import { EmptyState, Fact, Facts, PageHeader, Section } from "~/components/ui/page"
import { PageTrail, sitesCrumb } from "~/components/ui/page-trail"
import { LevelBadge, ScanBlockedBadge, ScanStatusBadge } from "~/components/ui/status-badge"
import { TextLink } from "~/components/ui/text-link"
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
    <Switch>
      <Match when={site.isPending}>
        <PageTrail crumbs={[sitesCrumb]} />
        <div role="status" aria-label="Loading the site" class="flex flex-col gap-6">
          <Skeleton class="h-6 w-48" />
          <Card class="gap-3 px-6">
            <Skeleton class="h-5 w-2/3" />
            <Skeleton class="h-5 w-1/2" />
          </Card>
        </div>
      </Match>
      <Match when={site.isLoadingError}>
        <PageTrail crumbs={[sitesCrumb]} />
        <LoadError title="Site could not be loaded" query={site} />
      </Match>
      {/* A failed background refetch keeps the site the query holds, and
          with it the page and an open delete dialog. */}
      <Match when={site.isSuccess || site.isRefetchError}>
        <PageTrail crumbs={[sitesCrumb, { label: site.data.name }]} />
        <PageHeader
          title={site.data.name}
          actions={
            <>
              <a href={`/sites/${site.data.id}/scans/new`} class={buttonVariants()}>
                <Radar aria-hidden="true" />
                Start a scan
              </a>
              <a
                href={`/sites/${site.data.id}/edit`}
                class={buttonVariants({ variant: "secondary" })}
              >
                <Pencil aria-hidden="true" />
                Edit site
              </a>
              <DeleteSite site={site.data} />
            </>
          }
        />
        <SiteDetails site={site.data} />
        <SiteScans siteId={site.data.id} />
      </Match>
    </Switch>
  )
}

function SiteDetails(props: { site: Site }) {
  return (
    <Card>
      <CardContent>
        <Facts>
          <Fact label="Start URLs">
            <ul class="flex flex-col gap-0.5 font-mono text-data">
              <For each={props.site.urls}>{(url) => <li class="wrap-break-word">{url}</li>}</For>
            </ul>
          </Fact>
          <Fact label="Hosts in scope" class="font-mono text-data wrap-break-word">
            {props.site.hosts.join(", ")}
          </Fact>
          <Fact label="Added" class="tabular-nums">
            <Time value={props.site.created_at} withTime />
          </Fact>
        </Facts>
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
      <Section title="Scans">
        {/* A failed poll keeps the scans the query holds, whose statuses may
            then be out of date. */}
        <Show when={scans.isRefetchError}>
          <LoadError variant="warn" title="Scans could not be refreshed" query={scans} />
        </Show>
        <Switch>
          <Match when={scans.isPending}>
            {/* Rows of the sheet the scans take, a bar in each column. */}
            <div role="status" aria-label="Loading scans" class="border-t">
              <Repeat count={2}>
                {() => (
                  <div class="flex flex-wrap items-center gap-y-2 py-3.5 not-last:border-b">
                    <div class="w-full px-3 md:w-auto lg:w-48">
                      <Skeleton class="h-5 w-36" />
                    </div>
                    <div class="px-3 lg:w-28">
                      <Skeleton class="h-5 w-12" />
                    </div>
                    <div class="px-3 lg:w-32">
                      <Skeleton class="h-5 w-16" />
                    </div>
                    <div class="px-3 lg:w-24">
                      <Skeleton class="h-5 w-8" />
                    </div>
                    <div class="px-3">
                      <Skeleton class="h-5 w-20" />
                    </div>
                  </div>
                )}
              </Repeat>
            </div>
          </Match>
          <Match when={scans.isLoadingError}>
            <LoadError title="Scans could not be loaded" query={scans} />
          </Match>
          {/* A failed background refetch keeps the scans the query holds. */}
          <Match when={(scans.isSuccess || scans.isRefetchError) && scans.data.length === 0}>
            <EmptyState>No scans of this site yet. Start a scan to check it.</EmptyState>
          </Match>
          {/* A sheet under the heading, a ruled row per scan at every width.
              Fixed columns from lg, so the table sits alike on every site.
              Between md and lg the page is too narrow for them. */}
          <Match when={scans.isSuccess || scans.isRefetchError}>
            <div class="border-t">
              <Table sheet class="lg:table-fixed">
                <TableHeader>
                  <TableRow>
                    <TableHead class="lg:w-48">Queued</TableHead>
                    <TableHead class="lg:w-28">Level</TableHead>
                    <TableHead class="lg:w-32">Route</TableHead>
                    <TableHead class="lg:w-24">Session</TableHead>
                    <TableHead>Status</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  <For each={scans.data} keyed={(scan) => scan.id}>
                    {(scan) => (
                      <TableRow>
                        <TableCell class="whitespace-nowrap tabular-nums">
                          <a
                            href={`/scans/${scan().id}`}
                            class="font-medium text-foreground underline-offset-4 hover:underline"
                          >
                            <Time value={scan().queued_at} withTime />
                          </a>
                        </TableCell>
                        <TableCell class="whitespace-nowrap">
                          <LevelBadge level={scan().level} />
                        </TableCell>
                        <TableCell data-label="Route" class="whitespace-nowrap">
                          {routeNames[scan().route]}
                        </TableCell>
                        <TableCell data-label="Session" class="whitespace-nowrap">
                          {scan().has_session ? "Yes" : "No"}
                        </TableCell>
                        <TableCell>
                          <span class="flex flex-wrap items-center gap-1.5">
                            <ScanStatusBadge
                              status={scan().status}
                              blocked={scan().blocked_warning}
                            />
                            <Show when={scan().blocked_warning}>
                              <ScanBlockedBadge />
                            </Show>
                          </span>
                        </TableCell>
                      </TableRow>
                    )}
                  </For>
                </TableBody>
              </Table>
            </div>
          </Match>
        </Switch>
      </Section>
      {/* With no scans, the scans' own empty state says how to start one. */}
      <Show when={(scans.isSuccess || scans.isRefetchError) && scans.data.length > 0}>
        <SiteFindings scans={scans.data} />
      </Show>
    </>
  )
}

/** The findings of the latest completed scan in scans, the site's scans
 *  newest first, under what that scan may have missed, or where they will
 *  show while no scan has completed: when the scan under way completes, or
 *  after the owner starts one. */
function SiteFindings(props: { scans: Scan[] }) {
  const latest = () => props.scans.find((scan) => scan.status === "completed")
  const underWay = () => props.scans.some((scan) => !scanEnded(scan.status))
  return (
    <Show
      when={latest()}
      fallback={
        <Section title="Findings">
          <EmptyState>
            {underWay()
              ? "No completed scan yet. Its findings show here when the current scan completes."
              : "No completed scan yet. Start a scan to see its findings here."}
          </EmptyState>
        </Section>
      }
    >
      {(scan) => (
        <Findings scan={scan()} source>
          <ScanGaps scan={scan()} />
        </Findings>
      )}
    </Show>
  )
}

/** How a run that did not complete is named in ScanGaps' notice. */
const notCompleted: Record<Exclude<RunState, "completed">, string> = {
  pending: "did not start",
  running: "did not finish",
  failed: "failed",
  cancelled: "was cancelled",
  timed_out: "timed out",
}

/** What a scan that has ended may have missed, so its findings never read as
 *  the whole site when a scanner failed or timed out, when egress refused or
 *  could not reach a destination, or when the scan was blocked or could not
 *  reach the site: each run that did not complete and the block, from scan, and whether
 *  coverage was cut short, from the scan's own view, read once since the scan
 *  has ended. Nothing when it missed nothing. Then, apart, whether the scan
 *  saw another certificate than the site's earlier scans, from the view too.
 *
 *  The notice is an alert, which a screen reader reads when it appears and
 *  again when its text changes, so it waits for the view and appears once
 *  with all of its text. A view that cannot be read leaves the runs and the
 *  block alone. */
function ScanGaps(props: { scan: Scan }) {
  const view = useQuery(() => ({
    queryKey: scanKey(props.scan.id),
    queryFn: ({ queryKey }) => getScan(queryKey[1]),
  }))
  // solid-query throws from data while the query has none, so each read
  // checks first.
  const cutShort = () => (view.isSuccess || view.isRefetchError) && view.data.coverage_warning
  const certificateChanged = () =>
    (view.isSuccess || view.isRefetchError) && view.data.certificate_changed
  const missed = () => [
    ...props.scan.runs.flatMap((run) =>
      run.state === "completed" ? [] : [`${run.scanner} ${notCompleted[run.state]}`],
    ),
    ...(cutShort() ? ["Outrider refused or could not reach some destinations"] : []),
    ...(props.scan.blocked_warning ? ["requests were blocked or could not reach the site"] : []),
  ]
  return (
    <>
      <Show when={view.isLoadingError}>
        <LoadError
          variant="warn"
          title="Coverage and certificate of this scan could not be loaded"
          query={view}
        />
      </Show>
      <Show when={!view.isPending && missed().length > 0}>
        <Alert variant="warn">
          <AlertTitle>Findings may be missing</AlertTitle>
          <AlertDescription>
            {`In this scan, ${new Intl.ListFormat("en", { type: "conjunction" }).format(missed())}. `}
            <TextLink href={`/scans/${props.scan.id}`}>Open the scan</TextLink> to see why.
          </AlertDescription>
        </Alert>
      </Show>
      <Show when={certificateChanged()}>
        <CertificateChanged />
      </Show>
    </>
  )
}

/** The delete button and its confirmation. The dialog stays open on a
 *  refusal, such as a scan still queued or running, and says why. */
function DeleteSite(props: { site: Site }) {
  const queryClient = useQueryClient()
  const navigate = useNavigate()
  const remove = useMutation(() => ({
    mutationFn: deleteSite,
    onSuccess: (_: undefined, id: number) => {
      // Away first, so the page's own query of the site is not refetched
      // into a 404 on its way out.
      navigate("/")
      queryClient.removeQueries({ queryKey: siteKey(id) })
      // The list drops the site at once, so the sites list opens without it,
      // and is read again for the rest. Not awaited: the mutation runs as a
      // Solid action, and the navigation above lands when the action ends.
      queryClient.setQueryData<Site[]>(sitesKey, (sites) => sites?.filter((site) => site.id !== id))
      void queryClient.invalidateQueries({ queryKey: sitesKey, exact: true })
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
