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
import {
  cancelScan,
  exportPath,
  getScan,
  levelNames,
  routeNames,
  scanEnded,
  scanKey,
} from "~/api/scans"
import { getSite, siteKey } from "~/api/sites"
import type { Exit, Refusal, Run, RunState, ScanView } from "~/api/types"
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
import {
  FindingMarkBadge,
  RunStateBadge,
  ScanBlockedBadge,
  ScanStatusBadge,
} from "~/components/ui/status-badge"
import { Time } from "~/components/ui/time"

type CancelMutation = UseMutationResult<undefined, Error, number>

/** One scan: its progress per scanner, cancelling it while it runs, whether
 *  it was blocked or saw another certificate, the destinations
 *  egress refused, its findings, a Tor scan's exits, and its export. The scan
 *  is polled every 2 s until it ends. */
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
        <PageTrail crumbs={[sitesCrumb]} />
        <div role="status" aria-label="Loading the scan" class="flex flex-col gap-6">
          <Skeleton class="h-6 w-48" />
          <Card class="gap-3 px-6">
            <Skeleton class="h-5 w-2/3" />
            <Skeleton class="h-5 w-1/2" />
          </Card>
          {/* Rows of the sheet the scanners take, a bar in each column. */}
          <div class="border-t">
            <Repeat count={3}>
              {() => (
                <div class="flex flex-wrap items-center gap-y-2 py-3.5 not-last:border-b">
                  <div class="w-full px-3 md:w-auto lg:w-28">
                    <Skeleton class="h-5 w-16" />
                  </div>
                  <div class="px-3 lg:w-28">
                    <Skeleton class="h-5 w-16" />
                  </div>
                  <div class="px-3 lg:w-56">
                    <Skeleton class="h-5 w-32" />
                  </div>
                  <div class="px-3">
                    <Skeleton class="h-5 w-12" />
                  </div>
                </div>
              )}
            </Repeat>
          </div>
        </div>
      </Match>
      <Match when={scan.isLoadingError}>
        <PageTrail crumbs={[sitesCrumb]} />
        <LoadError title="Scan could not be loaded" query={scan} />
      </Match>
      {/* A failed background refetch keeps the scan the query holds, and the
          polling goes on while the scan it holds has not ended. The page says
          so, since its status and phases may then be out of date. */}
      <Match when={scan.isSuccess || scan.isRefetchError}>
        <ScanTrail scan={scan.data} />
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
      <PageHeader
        title={`${levelNames[props.scan.level]} scan`}
        status={
          <>
            <ScanStatusBadge status={props.scan.status} blocked={props.scan.blocked_warning} />
            <Show when={props.scan.blocked_warning}>
              <ScanBlockedBadge />
            </Show>
          </>
        }
        actions={
          <>
            {/* The router takes every same-origin link that has no download
                attribute, and has no page at the export's address. */}
            <a
              href={exportPath(props.scan.id)}
              download
              class={buttonVariants({ variant: "secondary" })}
            >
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
          </>
        }
      />
      <Show when={cancel.isSuccess && !scanEnded(props.scan.status)}>
        {/* Focus comes here from the cancel's dialog, whose trigger is gone,
            so it is a status, not the part's alert, which a screen reader
            would read a second time. */}
        <Alert id={noticeId} tabindex={-1} role="status">
          <AlertTitle>Cancel requested</AlertTitle>
          <AlertDescription>The scan ends once its scanners have stopped.</AlertDescription>
        </Alert>
      </Show>
      <ScanOutcome scan={props.scan} />
      <Show when={props.scan.blocked_warning}>
        <Blocked reason={props.scan.blocked_reason} error={props.scan.error} />
      </Show>
      <Show when={props.scan.certificate_changed}>
        <CertificateChanged />
      </Show>
      <ScanFacts scan={props.scan} />
      <Runs scan={props.scan} />
      <Show when={props.scan.coverage_warning}>
        <Refusals refusals={props.scan.refusals} />
      </Show>
      <Show when={props.scan.other_hosts.length > 0}>
        <OtherHosts refused={props.scan.other_hosts} />
      </Show>
      <Show when={props.scan.third_party.length > 0}>
        <OtherSites refused={props.scan.third_party} />
      </Show>
      <Findings scan={props.scan} />
      <Show when={props.scan.route === "tor"}>
        <Exits exits={props.scan.exits} ended={scanEnded(props.scan.status)} />
      </Show>
    </>
  )
}

/** That the scan was blocked or could not reach the site, on a scan of any
 *  status, so its findings never read as the whole site: the server's reason,
 *  then what that means. The title names no culprit, since a Tor scan that no
 *  start URL answered, or whose Tor stopped, reads as blocked too. A warn
 *  alert with a title over what happened, as the coverage warning is, and with
 *  the scan's other verdicts at the top of the page. The reason is its own
 *  paragraph, as the server wrote it: a scanner's share reason opens with the
 *  scanner's name in lower case. A scan that failed blocked at its start has
 *  the reason as its error, which Scan failed gives, so it shows once. */
function Blocked(props: { reason: string; error: string | undefined }) {
  return (
    <Alert variant="warn">
      <AlertTitle>This scan was blocked or could not reach the site</AlertTitle>
      <AlertDescription>
        <Show when={props.reason !== props.error}>
          <p>{props.reason}</p>
        </Show>
        <p>Findings may be missing, so this is not a clean result.</p>
      </AlertDescription>
    </Alert>
  )
}

/** The scan's trail: Sites, the scan's site, named once it has loaded, and
 *  the scan. */
function ScanTrail(props: { scan: ScanView }) {
  const site = useQuery(() => ({
    queryKey: siteKey(props.scan.site_id),
    queryFn: ({ queryKey }) => getSite(queryKey[1]),
  }))
  return (
    <PageTrail
      crumbs={[
        sitesCrumb,
        {
          label: (
            <Show when={site.isSuccess || site.isRefetchError} fallback="Site">
              {site.data.name}
            </Show>
          ),
          href: `/sites/${props.scan.site_id}`,
        },
        { label: `${levelNames[props.scan.level]} scan` },
      ]}
    />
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
        <Facts>
          <Fact label="Start URLs">
            <ul class="flex flex-col gap-0.5 font-mono text-data">
              <For each={props.scan.urls}>{(url) => <li class="wrap-break-word">{url}</li>}</For>
            </ul>
          </Fact>
          <Fact label="Route">{routeNames[props.scan.route]}</Fact>
          <Fact label="Session">{props.scan.has_session ? "Yes" : "No"}</Fact>
          <Fact label="Queued" class="tabular-nums">
            <Time value={props.scan.queued_at} withTime />
          </Fact>
          <Fact label="Started" class="tabular-nums">
            <Show when={props.scan.started_at} fallback={ended() ? "Did not start" : "Not yet"}>
              {(at) => <Time value={at()} withTime />}
            </Show>
          </Fact>
          <Fact label="Finished" class="tabular-nums">
            <Show when={props.scan.finished_at} fallback="Not yet">
              {(at) => <Time value={at()} withTime />}
            </Show>
          </Fact>
        </Facts>
      </CardContent>
    </Card>
  )
}

/** Whether a run in state was stopped before its end. */
const stopped = (state: RunState) => state === "cancelled" || state === "timed_out"

/** Each scanner's run: its state, its phase and version as the scanner
 *  reports them, and why it failed or what it kept when it stopped early.
 *  The Details column shows only when a run has details. Under a Safe scan's
 *  runs, a note on which crawlers it ran. */
function Runs(props: { scan: ScanView }) {
  const details = () =>
    props.scan.runs.some((run) => (run.error ?? "") !== "" || stopped(run.state))
  return (
    <Section title="Scanners">
      {/* A sheet under the heading, a ruled row per run at every width.
          Fixed columns from lg, so a phase that changes with each poll moves
          no column, and Details, or else Version, takes the rest. Between md
          and lg the page is too narrow for them. */}
      <div class="border-t">
        <Table sheet class="lg:table-fixed">
          <TableHeader>
            <TableRow>
              <TableHead class="lg:w-28">Scanner</TableHead>
              <TableHead class="lg:w-28">State</TableHead>
              <TableHead class="lg:w-56">Phase</TableHead>
              <TableHead class={details() ? "lg:w-24" : undefined}>Version</TableHead>
              <Show when={details()}>
                <TableHead>Details</TableHead>
              </Show>
            </TableRow>
          </TableHeader>
          <TableBody>
            {/* A scan runs each scanner once, so the scanner names its run. */}
            <For each={props.scan.runs} keyed={(run) => run.scanner}>
              {(run) => (
                <TableRow>
                  <TableCell class="font-medium whitespace-nowrap">{run().scanner}</TableCell>
                  <TableCell class="whitespace-nowrap">
                    <RunStateBadge state={run().state} blocked={props.scan.blocked_warning} />
                  </TableCell>
                  <TableCell
                    data-label="Phase"
                    class="wrap-anywhere tabular-nums max-md:empty:hidden"
                  >
                    <RunPhase run={run()} hasSession={props.scan.has_session} />
                  </TableCell>
                  {/* A version may name a second tool, as nuclei's names
                      katana, so it wraps between words. */}
                  <TableCell
                    data-label="Version"
                    class="font-mono tabular-nums max-md:empty:hidden"
                  >
                    {run().version}
                  </TableCell>
                  <Show when={details()}>
                    <TableCell class="wrap-anywhere max-md:basis-full max-md:empty:hidden">
                      <RunDetails run={run()} />
                    </TableCell>
                  </Show>
                </TableRow>
              )}
            </For>
          </TableBody>
        </Table>
      </div>
      {/* ZAP's Client Spider submits every form it finds, and katana's
          browser every form it can submit with a click, so only Attack runs
          them. katana's other engine is no safer, so it crawls at Attack
          alone. */}
      <Show when={props.scan.level === "safe"}>
        <p class="text-muted-foreground">
          Safe scans crawl with ZAP's traditional spider alone, without a browser. Attack scans also
          crawl with katana's and ZAP's browsers, which submit forms.
        </p>
      </Show>
    </Section>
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

/** Why the run failed or stopped, as the server says it, one error a line
 *  as the runner joins a run's errors, and what a run stopped before its end
 *  kept: the Partial mark its findings carry, but a stopped zap run keeps
 *  none, and one stopped before it started has none. */
function RunDetails(props: { run: Run }) {
  return (
    <>
      <Show when={props.run.error}>
        {(error) => <p class="whitespace-pre-line first-letter:uppercase">{error()}</p>}
      </Show>
      <Show when={stopped(props.run.state)}>
        <Switch fallback={<FindingMarkBadge mark="partial" />}>
          <Match when={props.run.started_at === undefined}>
            <p class="text-muted-foreground">Stopped before it started.</p>
          </Match>
          <Match when={props.run.scanner === "zap"}>
            <p class="text-muted-foreground">Kept no findings.</p>
          </Match>
        </Switch>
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

/** The reason egress gives a start URL's host and port it could not connect
 *  to, where every other reason is a refusal. */
const unreachable = "unreachable"

/** What the coverage warning says happened to refused, a scan's refused and
 *  unreachable destinations, and the step that fixes it: a start URL for a
 *  host the owner did not name, a site that answers for one that could not
 *  be reached. A host a start URL redirects to is out of the scan's scope, so
 *  it is a refused one, and a start URL on it is the fix too. */
function coverageText(refused: Refusal[]): string {
  const down = refused.some((r) => r.reason === unreachable)
  const out = refused.some((r) => r.reason !== unreachable)
  if (down && out) {
    return "Outrider refused or could not reach these destinations, so what they serve was not scanned. Add a start URL on a host to scan it, and check that an unreachable host is up."
  }
  if (down) {
    return "Outrider could not reach these destinations, so what they serve was not scanned. Check that the site is up and reachable from Outrider, then scan again."
  }
  return "Outrider refused these destinations, so what they serve was not scanned. To scan another host, add a start URL on it."
}

/** The destinations egress refused or could not reach on a host and port a
 *  start URL names, and the hosts out of the scan's scope the start URLs
 *  redirect to, grouped by host, so the owner sees what the scan could not
 *  reach. A start URL's host and port egress could not connect to has the
 *  reason unreachable, and a redirect's reason names the start URL. */
function Refusals(props: { refusals: Refusal[] }) {
  const groups = createMemo(() => byHost(props.refusals))
  return (
    <Section title="Destinations not reached">
      <Alert variant="warn">
        <AlertTitle>Coverage cut short</AlertTitle>
        <AlertDescription>{coverageText(props.refusals)}</AlertDescription>
      </Alert>
      {/* A sheet under the heading, a ruled row per host at every width. */}
      <div class="border-t">
        <Table sheet>
          <TableHeader>
            <TableRow>
              <TableHead>Host</TableHead>
              <TableHead>Reason</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            <For each={groups()} keyed={(group) => group.host}>
              {(group) => (
                <TableRow>
                  {/* wrap-anywhere: a stacked row's column grows to its
                      min-content, and a host may have no break point. */}
                  <TableCell class="min-w-40 align-top font-mono wrap-anywhere">
                    {group().host}
                  </TableCell>
                  <TableCell class="max-md:basis-full">
                    <ul class="flex flex-col gap-0.5">
                      <For each={group().refused} keyed={(r) => `${r.port} ${r.reason}`}>
                        {(r) => <li class="tabular-nums">{`Port ${r().port}, ${r().reason}`}</li>}
                      </For>
                    </ul>
                  </TableCell>
                </TableRow>
              )}
            </For>
          </TableBody>
        </Table>
      </div>
    </Section>
  )
}

/** A refused destination as a start URL would name it: the host alone on 80
 *  and 443, which a URL's scheme implies, and with its port otherwise, an
 *  IPv6 address in brackets. */
function destination(r: Refusal): string {
  if (r.port === 80 || r.port === 443) return r.host
  return r.host.includes(":") ? `[${r.host}]:${r.port}` : `${r.host}:${r.port}`
}

/** The site's other hosts egress refused, those its pages load from that no
 *  start URL names, such as an API or CDN host on the site's own domain, or a
 *  start URL's host on another port, once each in the server's order. The
 *  scan did not reach what they serve, but a start URL on one scans it, so
 *  they show as a hint in muted text with no alert. */
function OtherHosts(props: { refused: Refusal[] }) {
  const labelId = createUniqueId()
  const hosts = createMemo(() => [...new Set(props.refused.map(destination))])
  return (
    <div class="flex flex-col gap-1 text-muted-foreground">
      <p id={labelId}>Other hosts of the site</p>
      <ul aria-labelledby={labelId} class="flex flex-col gap-0.5 font-mono text-data">
        <For each={hosts()}>{(host) => <li class="wrap-anywhere">{host}</li>}</For>
      </ul>
      <p>Pages also load from these hosts. Add one as a start URL to scan it.</p>
    </div>
  )
}

/** The hosts of other sites egress refused, the fonts, analytics and CDN
 *  files the site's pages ask for, once each in the server's order. They do
 *  not cut the scan's coverage on their own, so they show in muted text with
 *  no alert, and a note that a start URL redirected to another site does,
 *  which the server lists with the refusals for a scan without a session. */
function OtherSites(props: { refused: Refusal[] }) {
  const labelId = createUniqueId()
  const hosts = createMemo(() => [...new Set(props.refused.map((r) => r.host))])
  return (
    <div class="flex flex-col gap-1 text-muted-foreground">
      <p id={labelId}>Not fetched from other sites</p>
      <ul aria-labelledby={labelId} class="flex flex-col gap-0.5 font-mono text-data">
        <For each={hosts()}>{(host) => <li class="wrap-anywhere">{host}</li>}</For>
      </ul>
      <p>
        These alone do not cut coverage. A start URL that redirects to another site does, and a scan
        without a session lists it above.
      </p>
    </div>
  )
}

/** The Tor exits a Tor scan's circuits used, in the order first seen: the
 *  addresses the site saw instead of this server's. A running scan's samples
 *  add to them, so while it runs none may be recorded yet. An exit that had
 *  left Tor's consensus when Outrider asked for it has no address. */
function Exits(props: { exits: Exit[]; ended: boolean }) {
  return (
    <Section title="Tor exits">
      <Show
        when={props.exits.length > 0}
        fallback={<EmptyState>{props.ended ? "None recorded." : "None recorded yet."}</EmptyState>}
      >
        {/* A sheet under the heading, a ruled row per exit at every width. */}
        <div class="border-t">
          <Table sheet>
            <TableHeader>
              <TableRow>
                <TableHead>Nickname</TableHead>
                <TableHead>Fingerprint</TableHead>
                <TableHead>Address</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              <For each={props.exits} keyed={(exit) => exit.fingerprint}>
                {(exit) => (
                  <TableRow>
                    <TableCell class="font-medium wrap-anywhere">{exit().nickname}</TableCell>
                    <TableCell data-label="Fingerprint" class="font-mono wrap-anywhere">
                      {exit().fingerprint}
                    </TableCell>
                    <TableCell data-label="Address" class="font-mono wrap-anywhere">
                      <Show
                        when={exit().address !== ""}
                        fallback={<span class="font-sans text-muted-foreground">Not known</span>}
                      >
                        {exit().address}
                      </Show>
                    </TableCell>
                  </TableRow>
                )}
              </For>
            </TableBody>
          </Table>
        </div>
      </Show>
    </Section>
  )
}
