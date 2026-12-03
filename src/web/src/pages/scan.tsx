import { CircleStop, Download } from "@lucide/solid"
import { useParams } from "@solidjs/router"
import {
  type UseMutationResult,
  useMutation,
  useQuery,
  useQueryClient,
} from "@tanstack/solid-query"
import {
  createMemo,
  createSignal,
  createUniqueId,
  For,
  Match,
  Repeat,
  Show,
  Switch,
} from "solid-js"
import { cancelScan, exportPath, getScan, levelNames, scanEnded, scanKey } from "~/api/scans"
import { getSite, siteKey } from "~/api/sites"
import type { Refusal, Run, ScanView } from "~/api/types"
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
import { RunStateBadge, ScanStatusBadge } from "~/components/ui/status-badge"
import { Time } from "~/components/ui/time"

type CancelMutation = UseMutationResult<undefined, Error, number>

/** One scan: its progress per scanner, cancelling it while it runs, the
 *  destinations egress refused, its findings, and its export. The scan is
 *  polled every 2 s until it ends. */
export function ScanPage() {
  const params = useParams<{ id: string }>()
  const scanId = () => Number(params.id)
  const scan = useQuery(() => ({
    queryKey: scanKey(scanId()),
    queryFn: ({ queryKey }) => getScan(queryKey[1]),
    refetchInterval: (query) => {
      const status = query.state.data?.status
      return status === undefined || scanEnded(status) ? false : 2000
    },
  }))
  return (
    <Switch>
      <Match when={scan.isPending}>
        <div role="status" aria-label="Loading the scan" class="flex flex-col gap-6">
          <Skeleton class="h-5 w-24" />
          <Skeleton class="h-8 w-48" />
          <Card class="gap-3 px-4">
            <Skeleton class="h-5 w-2/3" />
            <Skeleton class="h-5 w-1/2" />
          </Card>
          <Card class="gap-4 px-4">
            <Repeat count={3}>
              {() => (
                <div class="flex gap-4">
                  <Skeleton class="h-5 w-20" />
                  <Skeleton class="h-5 w-20" />
                  <Skeleton class="h-5 flex-1" />
                </div>
              )}
            </Repeat>
          </Card>
        </div>
      </Match>
      <Match when={scan.isLoadingError}>
        <BackLink href="/">Sites</BackLink>
        <LoadError title="Scan could not be loaded" query={scan} />
      </Match>
      {/* A failed background refetch keeps the scan the query holds, and the
          polling goes on while the scan it holds has not ended. The page says
          so, since its status and phases may then be out of date. */}
      <Match when={scan.isSuccess || scan.isRefetchError}>
        <SiteBackLink siteId={scan.data.site_id} />
        <Show when={scan.isRefetchError}>
          <LoadError variant="warn" title="Scan could not be refreshed" query={scan} />
        </Show>
        <ScanBody scan={scan.data} />
      </Match>
    </Switch>
  )
}

/** The scan, and the state of cancelling it: the cancel's mutation and its
 *  dialog, whose success closes the dialog and shows what it did. */
function ScanBody(props: { scan: ScanView }) {
  const queryClient = useQueryClient()
  const noticeId = createUniqueId()
  const [cancelOpen, setCancelOpen] = createSignal(false)
  const cancel = useMutation(() => ({
    mutationFn: cancelScan,
    onSuccess: async (_: undefined, id: number) => {
      setCancelOpen(false)
      await queryClient.invalidateQueries({ queryKey: scanKey(id), exact: true })
    },
  }))
  return (
    <>
      <div class="flex flex-wrap items-start justify-between gap-4">
        <div class="flex flex-wrap items-center gap-3">
          <h1 class="text-display font-semibold">{levelNames[props.scan.level]} scan</h1>
          <ScanStatusBadge status={props.scan.status} />
        </div>
        <div class="flex flex-wrap gap-2">
          <a href={exportPath(props.scan.id)} class={buttonVariants({ variant: "outline" })}>
            <Download aria-hidden="true" />
            Export report
          </a>
          <CancelScan
            scan={props.scan}
            cancel={cancel}
            open={cancelOpen()}
            onOpenChange={(open) => {
              setCancelOpen(open)
              // A refusal shown at the last open is about that press.
              if (open) cancel.reset()
            }}
            afterCancel={`#${noticeId}`}
          />
        </div>
      </div>
      <Show when={cancel.isSuccess && !scanEnded(props.scan.status)}>
        {/* Focus comes here from the cancel's dialog, whose trigger is gone. */}
        <Alert id={noticeId} tabindex={-1}>
          <AlertTitle>Cancel requested</AlertTitle>
          <AlertDescription>The scan ends once its scanners have stopped.</AlertDescription>
        </Alert>
      </Show>
      <ScanOutcome scan={props.scan} />
      <ScanFacts scan={props.scan} />
      <Runs scan={props.scan} />
      <Show when={props.scan.coverage_warning}>
        <Refusals refusals={props.scan.refusals} />
      </Show>
      <Findings scan={props.scan} />
    </>
  )
}

/** A link back to the scan's site, named by the site once it has loaded. */
function SiteBackLink(props: { siteId: number }) {
  const site = useQuery(() => ({
    queryKey: siteKey(props.siteId),
    queryFn: ({ queryKey }) => getSite(queryKey[1]),
  }))
  return (
    <BackLink href={`/sites/${props.siteId}`}>
      <Show when={site.isSuccess || site.isRefetchError} fallback="Site">
        {site.data.name}
      </Show>
    </BackLink>
  )
}

/** What went wrong with a scan that has ended, so it never looks clean when
 *  a scanner failed: why a failed scan failed, or how many scanners of a
 *  completed one did not complete. */
function ScanOutcome(props: { scan: ScanView }) {
  const incomplete = () => props.scan.runs.filter((run) => run.state !== "completed").length
  return (
    <Switch>
      <Match when={props.scan.status === "failed"}>
        <Alert variant="bad">
          <AlertTitle>Scan failed</AlertTitle>
          <Show when={props.scan.error}>
            {(error) => (
              <AlertDescription class="first-letter:uppercase">{error()}</AlertDescription>
            )}
          </Show>
        </Alert>
      </Match>
      <Match when={props.scan.status === "completed" && incomplete() > 0}>
        <Alert variant="warn">
          <AlertTitle>
            {incomplete()} of {props.scan.runs.length} scanners did not complete
          </AlertTitle>
          <AlertDescription>
            This scan may be missing findings. The scanners below say why.
          </AlertDescription>
        </Alert>
      </Match>
    </Switch>
  )
}

function ScanFacts(props: { scan: ScanView }) {
  const ended = () => scanEnded(props.scan.status)
  return (
    <Card>
      <CardContent>
        <dl class="grid grid-cols-2 gap-x-8 gap-y-4 md:grid-cols-4">
          <div class="col-span-2 flex min-w-0 flex-col gap-1 md:col-span-4">
            <dt class="text-mini text-muted-foreground">Start URLs</dt>
            <dd>
              <ul class="flex flex-col gap-0.5 font-mono text-data">
                <For each={props.scan.urls}>{(url) => <li class="wrap-break-word">{url}</li>}</For>
              </ul>
            </dd>
          </div>
          <div class="flex flex-col gap-1">
            <dt class="text-mini text-muted-foreground">Session</dt>
            <dd class="text-data">{props.scan.has_session ? "Yes" : "No"}</dd>
          </div>
          <div class="flex flex-col gap-1">
            <dt class="text-mini text-muted-foreground">Queued</dt>
            <dd class="text-data">
              <Time value={props.scan.queued_at} withTime />
            </dd>
          </div>
          <div class="flex flex-col gap-1">
            <dt class="text-mini text-muted-foreground">Started</dt>
            <dd class="text-data">
              <Show when={props.scan.started_at} fallback={ended() ? "Did not start" : "Not yet"}>
                {(at) => <Time value={at()} withTime />}
              </Show>
            </dd>
          </div>
          <div class="flex flex-col gap-1">
            <dt class="text-mini text-muted-foreground">Finished</dt>
            <dd class="text-data">
              <Show when={props.scan.finished_at} fallback="Not yet">
                {(at) => <Time value={at()} withTime />}
              </Show>
            </dd>
          </div>
        </dl>
      </CardContent>
    </Card>
  )
}

/** Each scanner's run: its state, its phase and version as the scanner
 *  reports them, and why it failed or what it kept when it stopped early. */
function Runs(props: { scan: ScanView }) {
  return (
    <section class="flex flex-col gap-3">
      <h2 class="text-title font-semibold">Scanners</h2>
      <Card class="px-2 py-1">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Scanner</TableHead>
              <TableHead>State</TableHead>
              <TableHead>Phase</TableHead>
              <TableHead>Version</TableHead>
              <TableHead>Details</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {/* A scan runs each scanner once, so the scanner names its run. */}
            <For each={props.scan.runs} keyed={(run) => run.scanner}>
              {(run) => (
                <TableRow class="max-md:grid-cols-2">
                  <TableCell data-label="Scanner" class="font-mono font-medium whitespace-nowrap">
                    {run().scanner}
                  </TableCell>
                  <TableCell data-label="State" class="whitespace-nowrap">
                    <RunStateBadge state={run().state} />
                  </TableCell>
                  <TableCell data-label="Phase" class="min-w-32 wrap-anywhere max-md:empty:hidden">
                    <RunPhase run={run()} hasSession={props.scan.has_session} />
                  </TableCell>
                  <TableCell
                    data-label="Version"
                    class="font-mono whitespace-nowrap max-md:empty:hidden"
                  >
                    {run().version}
                  </TableCell>
                  <TableCell
                    data-label="Details"
                    class="wrap-anywhere max-md:col-span-2 max-md:empty:hidden"
                  >
                    <RunDetails run={run()} />
                  </TableCell>
                </TableRow>
              )}
            </For>
          </TableBody>
        </Table>
      </Card>
    </section>
  )
}

/** The run's phase. In a scan with a session zap reports none, since its
 *  plan, which its progress would echo, holds the session. */
function RunPhase(props: { run: Run; hasSession: boolean }) {
  return (
    <Show
      when={props.run.phase}
      fallback={
        <Show when={props.hasSession && props.run.scanner === "zap"}>
          <span class="text-muted-foreground">Not shown in a session scan</span>
        </Show>
      }
    >
      {props.run.phase}
    </Show>
  )
}

/** Why the run failed, as the server says it, and what a run stopped before
 *  its end kept: a stopped run keeps its findings so far, marked partial,
 *  but a stopped zap run keeps none. */
function RunDetails(props: { run: Run }) {
  const stopped = () => props.run.state === "cancelled" || props.run.state === "timed_out"
  const kept = () => {
    if (props.run.started_at === undefined) return "Stopped before it started."
    if (props.run.scanner === "zap") return "Stopped before it finished, so it kept no findings."
    return "Stopped before it finished. Its findings so far are kept, marked partial."
  }
  return (
    <>
      <Show when={props.run.error}>
        {(error) => <p class="first-letter:uppercase">{error()}</p>}
      </Show>
      <Show when={stopped()}>
        <p class="text-muted-foreground">{kept()}</p>
      </Show>
    </>
  )
}

type CancelScanProps = {
  scan: ScanView
  cancel: CancelMutation
  open: boolean
  onOpenChange: (open: boolean) => void
  /** Where focus goes when the dialog closes after a cancel went through, a
   *  CSS selector. */
  afterCancel: string
}

/** The cancel button and its confirmation. The button goes once a cancel
 *  went through, since another would do nothing and its dialog would reset
 *  what the page says about the first. The dialog stays while it is open even
 *  if the scan ends meanwhile, and the server's 409 then says so in it. */
function CancelScan(props: CancelScanProps) {
  return (
    <Show when={!scanEnded(props.scan.status) || props.open}>
      <AlertDialog open={props.open} onOpenChange={(open) => props.onOpenChange(open)}>
        <Show when={!props.cancel.isSuccess}>
          <AlertDialogTrigger
            render={(trigger) => <PrimitiveButton {...trigger} variant="destructive" />}
          >
            <CircleStop aria-hidden="true" />
            Cancel scan
          </AlertDialogTrigger>
        </Show>
        <AlertDialogContent finalFocus={props.cancel.isSuccess ? props.afterCancel : "trigger"}>
          <AlertDialogHeader>
            <AlertDialogTitle>Cancel this scan?</AlertDialogTitle>
            <AlertDialogDescription>
              Each scanner stops and keeps what it found so far, marked partial, apart from zap,
              which keeps nothing.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <Show when={props.cancel.isError}>
            <Alert variant="bad">
              <AlertTitle>Scan not cancelled</AlertTitle>
              <AlertDescription class="first-letter:uppercase">
                {props.cancel.error?.message}
              </AlertDescription>
            </Alert>
          </Show>
          <AlertDialogFooter>
            <AlertDialogCancel>Keep scan</AlertDialogCancel>
            {/* A refusal keeps the dialog open and shows in it, through
                cancel.error. */}
            <Button
              variant="destructive"
              busy={props.cancel.isPending}
              onClick={() => props.cancel.mutate(props.scan.id)}
            >
              Cancel scan
            </Button>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </Show>
  )
}

type HostRefusals = { host: string; refused: Refusal[] }

/** refused grouped by host, in the server's order: by host, then port and
 *  reason. */
function byHost(refused: Refusal[]): HostRefusals[] {
  const groups: HostRefusals[] = []
  for (const r of refused) {
    const last = groups.at(-1)
    if (last?.host === r.host) last.refused.push(r)
    else groups.push({ host: r.host, refused: [r] })
  }
  return groups
}

/** The destinations egress refused, grouped by host, so the owner sees what
 *  the site depends on that the scan could not reach. */
function Refusals(props: { refusals: Refusal[] }) {
  const groups = createMemo(() => byHost(props.refusals))
  return (
    <section class="flex flex-col gap-3">
      <h2 class="text-title font-semibold">Refused destinations</h2>
      <Alert variant="warn">
        <AlertTitle>Coverage cut short</AlertTitle>
        <AlertDescription>
          Outrider kept the scan to the site's own hosts and refused the requests below, so what
          they serve was not scanned. To scan another host next time, add a start URL on it to the
          site.
        </AlertDescription>
      </Alert>
      <Card class="px-2 py-1">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Host</TableHead>
              <TableHead>Refused</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            <For each={groups()} keyed={(group) => group.host}>
              {(group) => (
                <TableRow>
                  {/* wrap-anywhere: a stacked row's column grows to its
                      min-content, and a host may have no break point. */}
                  <TableCell data-label="Host" class="min-w-40 align-top font-mono wrap-anywhere">
                    {group().host}
                  </TableCell>
                  <TableCell data-label="Refused">
                    <ul class="flex flex-col gap-0.5">
                      <For each={group().refused} keyed={(r) => `${r.port} ${r.reason}`}>
                        {(r) => <li>{`Port ${r().port}, ${r().reason}`}</li>}
                      </For>
                    </ul>
                  </TableCell>
                </TableRow>
              )}
            </For>
          </TableBody>
        </Table>
      </Card>
    </section>
  )
}
