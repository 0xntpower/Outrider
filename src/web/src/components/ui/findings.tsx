import { type QueryClient, useMutation, useQuery, useQueryClient } from "@tanstack/solid-query"
import {
  createEffect,
  createMemo,
  createSignal,
  createUniqueId,
  For,
  Match,
  type ParentProps,
  Repeat,
  Show,
  Switch,
} from "solid-js"
import { ApiError } from "~/api/client"
import {
  dismissFinding,
  findingsKey,
  findingsKeys,
  getFindings,
  restoreFinding,
} from "~/api/findings"
import { levelNames, scanEnded } from "~/api/scans"
import type { Finding, FindingsView, MarkedFinding, RunState, Scan } from "~/api/types"
import {
  Accordion,
  AccordionContent,
  AccordionItem,
  AccordionTrigger,
} from "~/components/primitives/accordion"
import { Alert, AlertAction, AlertDescription, AlertTitle } from "~/components/primitives/alert"
import { RadioGroup, RadioGroupSegment } from "~/components/primitives/radio-group"
import { Skeleton } from "~/components/primitives/skeleton"
import { Textarea } from "~/components/primitives/textarea"
import { Button } from "~/components/ui/button"
import { FormField } from "~/components/ui/form-field"
import { LoadError } from "~/components/ui/load-error"
import { EmptyState, Section } from "~/components/ui/page"
import { FindingMarkBadge, SeverityBadge } from "~/components/ui/status-badge"
import { TextLink } from "~/components/ui/text-link"
import { Time } from "~/components/ui/time"
import { cn } from "~/lib/utils"

/** Which findings the list shows: all but the dismissed ones, the new ones
 *  among those, or the dismissed ones. */
type Filter = "all" | "new" | "dismissed"

const isFilter = (value: unknown): value is Filter =>
  value === "all" || value === "new" || value === "dismissed"

/** The last dismissal change the owner made here, naming its finding by
 *  fingerprint, which the notice that reports it looks up. */
type Change = { kind: "dismissed" | "restored"; fingerprint: string }

/** Whether a run in state has ended, so its findings are stored. */
const runEnded = (state: RunState) => state !== "pending" && state !== "running"

/** The scan's last findings the cache holds, from before its latest run
 *  ended, never another scan's. */
function earlierFindings(queryClient: QueryClient, scanId: number): FindingsView | undefined {
  return queryClient
    .getQueriesData<FindingsView>({ queryKey: [...findingsKeys, scanId] })
    .findLast(([, data]) => data !== undefined)?.[1]
}

/**
 * A scan's findings: the comparison with its baseline, a filter for all, new
 * and dismissed, each finding opening to its details and its dismissal, and
 * what the scan no longer finds. With source, for a page that is not the
 * scan's own, the comparison line opens with the scan they are from, and
 * children, what that page says about the scan, come first under the
 * heading.
 *
 * The findings are not polled. A scanner's findings are stored once when its
 * run ends, so the query's key counts the scan's ended runs, which the scan
 * page's own poll keeps current, and the findings are read again exactly
 * when a run ends. A dismissal reads every scan's findings again.
 */
export function Findings(props: ParentProps<{ scan: Scan; source?: boolean }>) {
  const ended = () => props.scan.runs.filter((run) => runEnded(run.state)).length
  const queryClient = useQueryClient()
  const findings = useQuery(() => {
    // Read here, where the options track it: the query calls initialData
    // later, outside any tracking scope.
    const scanId = props.scan.id
    return {
      queryKey: findingsKey(scanId, ended()),
      queryFn: ({ queryKey }) => getFindings(queryKey[1]),
      // When a run's end moves the key, the new query starts from this scan's
      // last findings, stale at once, so it reads the new ones at once. The
      // list keeps its open rows meanwhile, and a read that fails leaves the
      // list under the refresh warning like any failed refetch. Placeholder
      // data would not: a query that fails with no data of its own is a load
      // error, and solid-query throws from its data.
      initialData: () => earlierFindings(queryClient, scanId),
    }
  })
  const loaded = () => findings.isSuccess || findings.isRefetchError
  return (
    <>
      <Section title="Findings">
        {props.children}
        <Switch>
          <Match when={findings.isPending}>
            {/* Rows of the sheet the findings take: a severity chip, then a
                title over its facts. */}
            <div role="status" aria-label="Loading findings" class="border-t">
              <Repeat count={3}>
                {() => (
                  <div class="flex items-start gap-3 px-3 py-3 not-last:border-b">
                    <Skeleton class="h-5 w-16" />
                    <div class="flex flex-1 flex-col gap-1.5">
                      <Skeleton class="h-5 w-2/3" />
                      <Skeleton class="h-4 w-1/3" />
                    </div>
                  </div>
                )}
              </Repeat>
            </div>
          </Match>
          <Match when={findings.isLoadingError}>
            <LoadError title="Findings could not be loaded" query={findings} />
          </Match>
          {/* A failed background read keeps the findings the query holds,
              which may then be out of date. */}
          <Match when={loaded()}>
            <Show when={findings.isRefetchError}>
              <LoadError variant="warn" title="Findings could not be refreshed" query={findings} />
            </Show>
            <FindingsList view={findings.data} scan={props.scan} source={props.source === true} />
          </Match>
        </Switch>
      </Section>
      <Show when={loaded() && findings.data.has_baseline}>
        <Fixed
          findings={findings.data.fixed}
          blocked={props.scan.blocked_warning}
          cut={findings.data.coverage_warning}
        />
      </Show>
    </>
  )
}

/** The comparison line, the filter, the notice of the last dismissal change
 *  and the findings the filter shows. */
function FindingsList(props: { view: FindingsView; scan: Scan; source: boolean }) {
  const noticeId = createUniqueId()
  const [filter, setFilter] = createSignal<Filter>("all")
  const [change, setChange] = createSignal<Change>()
  // The finding acted on leaves the list it was in, and its control with it,
  // so focus goes to the notice that says what happened.
  createEffect(change, (current) => {
    if (current !== undefined) document.getElementById(noticeId)?.focus()
  })
  const kept = createMemo(() => props.view.findings.filter((finding) => !finding.dismissed))
  const dismissed = createMemo(() => props.view.findings.filter((finding) => finding.dismissed))
  const fresh = createMemo(() => kept().filter((finding) => finding.new))
  const shown = () => {
    const chosen = filter()
    if (chosen === "new") return fresh()
    if (chosen === "dismissed") return dismissed()
    return kept()
  }
  return (
    <>
      <Comparison view={props.view} from={props.source ? props.scan : undefined} />
      <Show when={props.view.findings.length > 0}>
        <RadioGroup
          aria-label="Findings to show"
          value={filter()}
          onValueChange={(value) => {
            if (isFilter(value)) setFilter(value)
          }}
          class="inline-flex w-auto gap-0.5 self-start rounded-lg border bg-background/40 p-0.5"
        >
          <FilterSegment value="all" label="All" count={kept().length} />
          <FilterSegment value="new" label="New" count={fresh().length} />
          <FilterSegment value="dismissed" label="Dismissed" count={dismissed().length} />
        </RadioGroup>
      </Show>
      <Show when={change()} keyed>
        {(current) => (
          <ChangeNotice
            id={noticeId}
            change={current}
            view={props.view}
            siteId={props.scan.site_id}
            onChange={setChange}
          />
        )}
      </Show>
      <Show
        when={shown().length > 0}
        fallback={<EmptyState>{emptyText(filter(), props.view, props.scan)}</EmptyState>}
      >
        {/* A sheet under the heading: a rule above the rows and rules
            between them, with no box to clip a focus outline (HRW 8.1). */}
        <Accordion multiple class="border-t">
          <For each={shown()} keyed={(finding) => finding.id}>
            {(finding) => (
              <FindingItem finding={finding()} siteId={props.scan.site_id} onChange={setChange} />
            )}
          </For>
        </Accordion>
      </Show>
    </>
  )
}

/** The clause an empty list of a blocked scan ends with, so it never reads
 *  clean. It names no culprit: Tor that stopped, or a start URL no exit
 *  reached, reads as blocked too. */
const notClean = "this scan was blocked or could not reach the site, so this is not a clean result."

/** The clause an empty list of a scan whose coverage was cut, and that was
 *  not blocked, ends with: egress refused or could not reach part of the
 *  site, as when an http:// site went down. */
const notAllReached = "this scan could not reach all of the site, so this is not a clean result."

/** The clause that keeps an empty list of scan, whose findings are view, from
 *  reading clean, or undefined when the scan was neither blocked nor cut
 *  short. A blocked scan keeps the blocked wording when both hold. */
function caveat(view: FindingsView, scan: Scan): string | undefined {
  if (scan.blocked_warning) return notClean
  return view.coverage_warning ? notAllReached : undefined
}

/** What an empty list says: why the scan has no findings, or why the filter
 *  holds none, and where to look instead. A blocked or cut-short scan's list
 *  never reads clean, while it runs either, since the server warns as soon as
 *  it sees a block or a cut. */
function emptyText(filter: Filter, view: FindingsView, scan: Scan): string {
  const unclean = caveat(view, scan)
  if (view.findings.length === 0) {
    if (unclean) return `No findings, but ${unclean}`
    return scanEnded(scan.status)
      ? "No findings in this scan."
      : "No findings yet. Each scanner's findings show here when it ends."
  }
  if (filter === "new") {
    if (!view.has_baseline) {
      return "No finding is marked new without an earlier scan to compare with."
    }
    return unclean
      ? `No new findings since the earlier scan, but ${unclean}`
      : "No new findings since the earlier scan."
  }
  if (filter === "dismissed") return "No dismissed findings. Open a finding to dismiss it."
  return "Every finding is dismissed. Choose Dismissed to list them."
}

/** What new and fixed are measured against, in one line: the baseline,
 *  linked, or the lack of one. With from, the line opens with that scan,
 *  the one the findings are from, its level and its date linked. */
function Comparison(props: { view: FindingsView; from: Scan | undefined }) {
  const baseline = () => (props.view.has_baseline ? props.view.baseline_scan_id : undefined)
  const earlier = (id: number) => <TextLink href={`/scans/${id}`}>earlier scan</TextLink>
  return (
    <p class="text-muted-foreground">
      <Show
        when={props.from}
        fallback={
          <Show when={baseline()} fallback="No earlier scan to compare with.">
            {(id) => <>Compared with an {earlier(id())}.</>}
          </Show>
        }
      >
        {(scan) => (
          <>
            From the {levelNames[scan().level]} scan of{" "}
            <TextLink href={`/scans/${scan().id}`}>
              <Time value={scan().queued_at} withTime />
            </TextLink>
            <Show when={baseline()} fallback=". No earlier scan to compare with.">
              {(id) => <>, compared with an {earlier(id())}.</>}
            </Show>
          </>
        )}
      </Show>
    </p>
  )
}

function FilterSegment(props: { value: Filter; label: string; count: number }) {
  return (
    <RadioGroupSegment value={props.value}>
      {props.label} <span class="text-muted-foreground tabular-nums">{props.count}</span>
    </RadioGroupSegment>
  )
}

/** What the owner just did to a dismissal, with Undo after a dismissal. A
 *  failed Undo shows below it, and the notice stays to try again. */
function ChangeNotice(props: {
  id: string
  change: Change
  view: FindingsView
  siteId: number
  onChange: (change: Change) => void
}) {
  const undo = useRestore(
    () => props.siteId,
    (change) => props.onChange(change),
  )
  const title = () =>
    props.view.findings.find((finding) => finding.fingerprint === props.change.fingerprint)
      ?.title ?? "The finding"
  return (
    <>
      {/* A status, not the part's alert: focus moves here, and a screen
          reader would read an alert a second time. */}
      <Alert id={props.id} tabindex={-1} role="status">
        <Switch>
          <Match when={props.change.kind === "dismissed"}>
            <AlertTitle>Finding dismissed</AlertTitle>
            <AlertDescription class="wrap-break-word">
              {`${title()} is now listed under Dismissed.`}
            </AlertDescription>
            <AlertAction>
              <Button
                variant="secondary"
                size="sm"
                busy={undo.isPending}
                onClick={() => undo.mutate(props.change.fingerprint)}
              >
                Undo
              </Button>
            </AlertAction>
          </Match>
          <Match when={props.change.kind === "restored"}>
            <AlertTitle>Finding restored</AlertTitle>
            <AlertDescription class="wrap-break-word">
              {`${title()} is back under All.`}
            </AlertDescription>
          </Match>
        </Switch>
      </Alert>
      <Show when={undo.isError}>
        <Alert variant="bad">
          <AlertTitle>Finding not restored</AlertTitle>
          <AlertDescription class="first-letter:uppercase">{undo.error?.message}</AlertDescription>
        </Alert>
      </Show>
    </>
  )
}

/** The mutation that lifts the dismissal of the finding with a fingerprint
 *  on the site, reports the change, then reads every scan's findings again,
 *  since a dismissal holds in all of the site's scans. */
function useRestore(siteId: () => number, onChange: (change: Change) => void) {
  const queryClient = useQueryClient()
  return useMutation(() => ({
    mutationFn: (fingerprint: string) => restoreFinding(siteId(), fingerprint),
    onSuccess: async (_: undefined, fingerprint: string) => {
      onChange({ kind: "restored", fingerprint })
      await queryClient.invalidateQueries({ queryKey: findingsKeys })
    },
  }))
}

/** One finding as a row of the list, which opens to its details. */
function FindingItem(props: {
  finding: MarkedFinding
  siteId: number
  onChange: (change: Change) => void
}) {
  return (
    <AccordionItem value={String(props.finding.id)}>
      {/* min-w-0: a flex item keeps its min-content width, which a title
          with no break point would hold wider than a phone. */}
      <AccordionTrigger class="min-w-0 gap-3 px-3">
        <FindingSummary finding={props.finding}>
          <Show when={props.finding.new}>
            <FindingMarkBadge mark="new" />
          </Show>
          <Show when={props.finding.partial}>
            <FindingMarkBadge mark="partial" />
          </Show>
          <Show when={props.finding.unknown}>
            <FindingMarkBadge mark="unknown" />
          </Show>
        </FindingSummary>
      </AccordionTrigger>
      {/* From md the details start under the title: the trigger's px-3, the
          severity badge's w-16 and the gap-3 after it. */}
      <AccordionContent class="px-3 md:pl-22">
        <FindingDetails
          finding={props.finding}
          siteId={props.siteId}
          onChange={(change) => props.onChange(change)}
        />
      </AccordionContent>
    </AccordionItem>
  )
}

/** A finding at a glance: its severity, its title with children, its marks,
 *  after it, and its host, scanner and how many places it was seen, each a
 *  fact of its own. */
function FindingSummary(props: ParentProps<{ finding: Finding }>) {
  const places = () =>
    props.finding.location_count === 1 ? "1 location" : `${props.finding.location_count} locations`
  return (
    <span class="flex min-w-0 flex-1 items-start gap-3">
      <SeverityBadge severity={props.finding.severity} />
      <span class="flex min-w-0 flex-col gap-1">
        <span class="flex flex-wrap items-center gap-x-2 gap-y-1">
          <span class="min-w-0 font-medium text-foreground wrap-break-word">
            {props.finding.title}
          </span>
          {props.children}
        </span>
        <span class="flex flex-wrap gap-x-4 gap-y-0.5 text-mini font-normal text-muted-foreground">
          <span class="min-w-0 font-mono wrap-anywhere">{props.finding.host}</span>
          <span>{props.finding.scanner}</span>
          <span class="tabular-nums">{places()}</span>
        </span>
      </span>
    </span>
  )
}

/** Everything the scanner said about a finding, what its marks mean, and its
 *  dismissal. */
function FindingDetails(props: {
  finding: MarkedFinding
  siteId: number
  onChange: (change: Change) => void
}) {
  return (
    <div class="flex flex-col gap-4 pt-1">
      <Show when={props.finding.unknown}>
        <div class="text-muted-foreground">
          Unknown: its scanner did not complete in this scan or in the earlier one, so Outrider
          cannot tell whether it is new.
        </div>
      </Show>
      <Show when={props.finding.partial}>
        <div class="text-muted-foreground">
          Partial: its scanner stopped before it finished, so this finding may be missing locations.
        </div>
      </Show>
      <dl class="grid gap-x-8 gap-y-4 md:grid-cols-3">
        <Detail label="Rule" class="font-mono wrap-anywhere">
          {`${props.finding.scanner} ${props.finding.rule_id}`}
        </Detail>
        <Show when={props.finding.confidence}>
          {(confidence) => (
            <Detail label="Confidence" class="first-letter:uppercase">
              {confidence()}
            </Detail>
          )}
        </Show>
        <Show when={props.finding.cwe}>
          {(cwe) => <Detail label="CWE">{`CWE-${cwe()}`}</Detail>}
        </Show>
        <Show when={props.finding.description}>
          {(text) => (
            <Detail
              label="Description"
              wide
              class="max-w-prose whitespace-pre-line wrap-break-word"
            >
              {text()}
            </Detail>
          )}
        </Show>
        <Show when={props.finding.solution}>
          {(text) => (
            <Detail label="Solution" wide class="max-w-prose whitespace-pre-line wrap-break-word">
              {text()}
            </Detail>
          )}
        </Show>
        <Show when={(props.finding.references?.length ?? 0) > 0}>
          <Detail label="References" wide>
            <ul class="flex flex-col gap-1">
              <For each={props.finding.references}>
                {(reference) => (
                  <li class="wrap-anywhere">
                    <Show
                      when={isWebAddress(reference)}
                      fallback={<span class="font-mono">{reference}</span>}
                    >
                      <TextLink href={reference} target="_blank" rel="noreferrer" class="font-mono">
                        {reference}
                      </TextLink>
                    </Show>
                  </li>
                )}
              </For>
            </ul>
          </Detail>
        </Show>
        <Show when={props.finding.location_count > 0}>
          <Detail label="Locations" wide>
            <Locations finding={props.finding} />
          </Detail>
        </Show>
      </dl>
      <Show
        when={props.finding.dismissed}
        fallback={
          <DismissForm
            finding={props.finding}
            siteId={props.siteId}
            onChange={(change) => props.onChange(change)}
          />
        }
      >
        <Dismissal
          finding={props.finding}
          siteId={props.siteId}
          onChange={(change) => props.onChange(change)}
        />
      </Show>
    </div>
  )
}

/** One labelled value of a finding's details. A wide one takes the whole
 *  row, and class styles the value. */
function Detail(props: ParentProps<{ label: string; wide?: boolean; class?: string }>) {
  return (
    <div class={cn("flex min-w-0 flex-col gap-1", props.wide === true && "md:col-span-3")}>
      <dt class="text-muted-foreground">{props.label}</dt>
      <dd class={props.class}>{props.children}</dd>
    </div>
  )
}

/** Whether a reference is a web address, the only kind that becomes a link.
 *  A script, a relative or protocol-relative path, or any other scheme stays
 *  text, since a scanner copies references from what it scanned. */
function isWebAddress(reference: string): boolean {
  try {
    const url = new URL(reference)
    return (url.protocol === "https:" || url.protocol === "http:") && url.host !== ""
  } catch {
    // A reference that does not parse on its own, such as a relative path.
    return false
  }
}

/** The places a finding was seen, as text: a URL here may carry the attack
 *  payload that found it, so none is a link. The count of the places not
 *  listed closes the list. */
function Locations(props: { finding: Finding }) {
  const unlisted = () => props.finding.location_count - props.finding.locations.length
  return (
    <ul class="flex flex-col gap-2">
      {/* A finding's locations are distinct by method, URL and parameter. */}
      <For
        each={props.finding.locations}
        keyed={(location) => `${location.method ?? ""} ${location.url} ${location.param ?? ""}`}
      >
        {(location) => (
          <li class="flex flex-col gap-0.5">
            <span class="font-mono wrap-anywhere">
              {location().method === undefined
                ? location().url
                : `${location().method} ${location().url}`}
            </span>
            <Show when={location().param}>
              {(param) => (
                <span class="text-muted-foreground">
                  Parameter <span class="font-mono text-foreground wrap-anywhere">{param()}</span>
                </span>
              )}
            </Show>
            <Show when={location().evidence}>
              {(evidence) => (
                <span class="text-muted-foreground">
                  Evidence{" "}
                  <code class="font-mono whitespace-pre-wrap text-foreground wrap-anywhere">
                    {evidence()}
                  </code>
                </span>
              )}
            </Show>
          </li>
        )}
      </For>
      <Show when={unlisted() > 0}>
        <li class="text-muted-foreground">{`and ${unlisted()} more`}</li>
      </Show>
    </ul>
  )
}

type DismissRequest = { fingerprint: string; reason: string }

/** Dismissing the finding, with an optional reason. A refused reason shows
 *  under its field, any other refusal above the button. */
function DismissForm(props: {
  finding: MarkedFinding
  siteId: number
  onChange: (change: Change) => void
}) {
  const queryClient = useQueryClient()
  let reasonField: HTMLTextAreaElement | undefined
  const dismiss = useMutation(() => ({
    mutationFn: (request: DismissRequest) =>
      dismissFinding(props.siteId, request.fingerprint, request.reason),
    onSuccess: async (_: undefined, request: DismissRequest) => {
      props.onChange({ kind: "dismissed", fingerprint: request.fingerprint })
      await queryClient.invalidateQueries({ queryKey: findingsKeys })
    },
  }))
  const reasonErrors = () => {
    const error = dismiss.error
    const refused = error instanceof ApiError ? error.fields.reason : undefined
    return refused === undefined ? [] : [refused]
  }
  return (
    <form
      class="flex flex-col items-start gap-3 border-t pt-4"
      novalidate
      onSubmit={(event) => {
        event.preventDefault()
        dismiss.mutate({ fingerprint: props.finding.fingerprint, reason: reasonField?.value ?? "" })
      }}
    >
      <div class="w-full max-w-xl">
        <FormField
          label="Reason (optional)"
          help="Dismissing hides this finding in every scan of this site and leaves it out of the export."
          errors={reasonErrors()}
        >
          {(control) => <Textarea {...control} ref={reasonField} rows={2} />}
        </FormField>
      </div>
      <Show when={dismiss.isError && reasonErrors().length === 0}>
        <Alert variant="bad">
          <AlertTitle>Finding not dismissed</AlertTitle>
          <AlertDescription class="first-letter:uppercase">
            {dismiss.error?.message}
          </AlertDescription>
        </Alert>
      </Show>
      <Button type="submit" variant="secondary" busy={dismiss.isPending}>
        Dismiss
      </Button>
    </form>
  )
}

/** A dismissed finding's reason, and restoring it. */
function Dismissal(props: {
  finding: MarkedFinding
  siteId: number
  onChange: (change: Change) => void
}) {
  const restore = useRestore(
    () => props.siteId,
    (change) => props.onChange(change),
  )
  return (
    <div class="flex flex-col items-start gap-3 border-t pt-4">
      <dl class="flex flex-col gap-1">
        <dt class="text-muted-foreground">Dismissal reason</dt>
        <dd class="whitespace-pre-line wrap-break-word">
          <Show
            when={props.finding.dismissal_reason !== ""}
            fallback={<span class="text-muted-foreground">None given</span>}
          >
            {props.finding.dismissal_reason}
          </Show>
        </dd>
      </dl>
      <Show when={restore.isError}>
        <Alert variant="bad">
          <AlertTitle>Finding not restored</AlertTitle>
          <AlertDescription class="first-letter:uppercase">
            {restore.error?.message}
          </AlertDescription>
        </Alert>
      </Show>
      <Button
        variant="secondary"
        busy={restore.isPending}
        onClick={() => restore.mutate(props.finding.fingerprint)}
      >
        Restore
      </Button>
    </div>
  )
}

/** The baseline's findings this scan no longer has. The server lists only
 *  those of scanners that completed in both scans, which the section says,
 *  as what the list covers.
 *  It names no scanner: the view holds only this scan's runs, and a scanner
 *  that failed in the baseline but completed now with nothing found leaves
 *  no trace in it, so a list would read as complete when it may not be.
 *  A blocked scan's scanner may have met the block where the finding was, and
 *  a scan whose coverage was cut, blocked or not, may not have reached it, as
 *  when an http:// site went down and egress answered every request itself.
 *  So for either the section claims no fixes: its heading says the findings
 *  were not found this time, and when it lists any the caveat stands in the
 *  foreground under it. Its empty list claims no more than the server
 *  compares, those scanners alone. */
function Fixed(props: { findings: Finding[]; blocked: boolean; cut: boolean }) {
  const unsure = () => props.blocked || props.cut
  return (
    <Section title={unsure() ? "Not found this time" : "Fixed since the earlier scan"}>
      <div class="flex flex-col gap-1">
        <Show when={unsure() && props.findings.length > 0}>
          <p class="font-medium text-foreground">
            {props.blocked
              ? "This scan was blocked or could not reach the site, so these may still be there."
              : "This scan could not reach all of the site, so these may still be there."}
          </p>
        </Show>
        <p class="text-muted-foreground">Covers scanners that completed in both scans.</p>
      </div>
      <Show
        when={props.findings.length > 0}
        fallback={
          <EmptyState>
            {unsure()
              ? "Those scanners found again everything they found in the earlier scan."
              : "Nothing fixed since the earlier scan."}
          </EmptyState>
        }
      >
        {/* A sheet under the heading, as the findings list is. */}
        <ul class="border-t">
          <For each={props.findings} keyed={(finding) => finding.id}>
            {(finding) => (
              <li class="flex px-3 py-3 text-data not-last:border-b">
                <FindingSummary finding={finding()} />
              </li>
            )}
          </For>
        </ul>
      </Show>
    </Section>
  )
}
