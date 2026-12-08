// The JSON shapes the pages read, each with the guard apiFetch checks an
// answer against. Times are RFC 3339 text in UTC. The server leaves a time
// that is not set yet out of the JSON, so those fields are optional.

/** Every error answer of the API: a message, and what is wrong with each
 *  request field it names. */
export interface ErrorBody {
  error: string
  fields: Record<string, string>
}

/** The server's answer on /healthz. */
export interface Health {
  status: string
  version: string
}

/** A saved site. urls are its start URLs in the owner's order, hosts their
 *  hosts, sorted and each once: the scope a scan of it reaches. */
export interface Site {
  id: number
  name: string
  urls: string[]
  hosts: string[]
  created_at: string
}

/** How hard a scan hits the site. */
export type Level = "safe" | "attack"

/** How a scan's requests leave: from this server's own address, or through
 *  Tor exits. */
export type Route = "direct" | "tor"

/** Where a scan stands. */
export type ScanStatus = "queued" | "running" | "completed" | "failed" | "cancelled"

/** Where one scanner's run inside a scan stands. */
export type RunState = "pending" | "running" | "completed" | "failed" | "cancelled" | "timed_out"

/** One scanner's share of a scan. */
export interface Run {
  scanner: string
  state: RunState
  phase?: string
  version?: string
  error?: string
  started_at?: string
  finished_at?: string
}

/** One scan of a site. urls and hosts are the site's as they were when the
 *  scan was queued. blocked_reason says why the scan reads as blocked, in
 *  sentences for the owner, and is empty when it does not. blocked_warning
 *  is set whenever it is not empty, on a scan of any status. */
export interface Scan {
  id: number
  site_id: number
  level: Level
  route: Route
  has_session: boolean
  urls: string[]
  hosts: string[]
  status: ScanStatus
  error?: string
  blocked_warning: boolean
  blocked_reason: string
  queued_at: string
  started_at?: string
  finished_at?: string
  runs: Run[]
}

/** A destination egress refused or could not reach during a scan, once per
 *  host, port and reason, or a host out of the scan's scope that a start URL
 *  redirects to. A start URL's host and port egress could not connect to has
 *  the reason unreachable, and a redirect's reason names the start URL. */
export interface Refusal {
  host: string
  port: number
  reason: string
}

/** A Tor exit a Tor scan's circuits used. address is empty for an exit that
 *  had left Tor's consensus when Outrider asked for it. */
export interface Exit {
  fingerprint: string
  nickname: string
  address: string
}

/** A scan as its page shows it. refusals are the destinations that cut the
 *  scan's coverage, a start URL's host and port refused or not reached, or a
 *  start URL's redirect out of the scan's scope, and coverage_warning is set
 *  when there is any. other_hosts are the site's other hosts and ports egress
 *  refused, such as an API or CDN host its pages load from, which no start
 *  URL names. third_party are the hosts of other sites egress refused, the
 *  fonts, analytics and CDN files a page asks for. Neither sets the warning.
 *  All three are sorted by host, port and reason. certificate_changed is set
 *  when the site's certificate differs from the one its earlier scans saw, on
 *  either route. exits are the Tor exits a Tor scan used, in the order first
 *  seen, and empty for a direct scan. */
export interface ScanView extends Scan {
  refusals: Refusal[]
  other_hosts: Refusal[]
  third_party: Refusal[]
  coverage_warning: boolean
  certificate_changed: boolean
  exits: Exit[]
}

/** How serious a finding is, most serious first. */
export type Severity = "critical" | "high" | "medium" | "low" | "info"

/** One place a finding was seen: the URL, and where they apply, the method,
 *  the parameter and what the scanner saw there. */
export interface FindingLocation {
  url: string
  method?: string
  param?: string
  evidence?: string
}

/** One scanner rule firing on one host, as a scan stored it. fingerprint is
 *  its identity across scans, which a dismissal names. locations lists at
 *  most 100 of the places it was seen and location_count counts them all.
 *  partial is set when the scanner's run stopped before its end. */
export interface Finding {
  id: number
  fingerprint: string
  scanner: string
  rule_id: string
  host: string
  title: string
  severity: Severity
  confidence?: string
  cwe?: number
  description?: string
  solution?: string
  references?: string[]
  locations: FindingLocation[]
  location_count: number
  partial?: boolean
}

/** A scan's finding marked against its baseline, the earlier scan it is
 *  compared with, and the site's dismissals. new and unknown are never both
 *  set, and neither without a baseline: unknown means its scanner did not
 *  complete in one of the two scans. dismissal_reason is empty when the
 *  finding is not dismissed or was dismissed without a reason. */
export interface MarkedFinding extends Finding {
  new: boolean
  unknown: boolean
  dismissed: boolean
  dismissal_reason: string
}

/** A scan's findings as its page shows them, in the server's order: by
 *  severity, most severe first, then title and host. fixed holds the
 *  baseline's findings this scan no longer has, in the same order.
 *  baseline_scan_id is left out when has_baseline is false. coverage_warning
 *  is the scan's: set when egress refused or could not reach part of the
 *  site, so what the scan did not find again may only have been out of its
 *  reach. */
export interface FindingsView {
  has_baseline: boolean
  baseline_scan_id?: number
  findings: MarkedFinding[]
  fixed: Finding[]
  dismissed_count: number
  coverage_warning: boolean
}

const levels: readonly string[] = ["safe", "attack"] satisfies Level[]
const routes: readonly string[] = ["direct", "tor"] satisfies Route[]
const severities: readonly string[] = [
  "critical",
  "high",
  "medium",
  "low",
  "info",
] satisfies Severity[]
const statuses: readonly string[] = [
  "queued",
  "running",
  "completed",
  "failed",
  "cancelled",
] satisfies ScanStatus[]
const runStates: readonly string[] = [
  "pending",
  "running",
  "completed",
  "failed",
  "cancelled",
  "timed_out",
] satisfies RunState[]

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value)
}

const isString = (value: unknown): value is string => typeof value === "string"

const isOptionalString = (value: unknown) => value === undefined || isString(value)

const isOptionalNumber = (value: unknown) => value === undefined || typeof value === "number"

const isOptionalBoolean = (value: unknown) => value === undefined || typeof value === "boolean"

const isStringList = (value: unknown) => Array.isArray(value) && value.every(isString)

const isOneOf = (value: unknown, names: readonly string[]) =>
  isString(value) && names.includes(value)

/** An answer with no body, such as a 204 or a 202. */
export const isNothing = (value: unknown): value is undefined => value === undefined

export function isErrorBody(value: unknown): value is ErrorBody {
  return (
    isRecord(value) &&
    isString(value.error) &&
    isRecord(value.fields) &&
    Object.values(value.fields).every(isString)
  )
}

export function isHealth(value: unknown): value is Health {
  return isRecord(value) && isString(value.status) && isString(value.version)
}

export function isSite(value: unknown): value is Site {
  return (
    isRecord(value) &&
    typeof value.id === "number" &&
    isString(value.name) &&
    isStringList(value.urls) &&
    isStringList(value.hosts) &&
    isString(value.created_at)
  )
}

export function isSiteList(value: unknown): value is Site[] {
  return Array.isArray(value) && value.every(isSite)
}

function isRun(value: unknown): value is Run {
  return (
    isRecord(value) &&
    isString(value.scanner) &&
    isOneOf(value.state, runStates) &&
    isOptionalString(value.phase) &&
    isOptionalString(value.version) &&
    isOptionalString(value.error) &&
    isOptionalString(value.started_at) &&
    isOptionalString(value.finished_at)
  )
}

export function isScan(value: unknown): value is Scan {
  return (
    isRecord(value) &&
    typeof value.id === "number" &&
    typeof value.site_id === "number" &&
    isOneOf(value.level, levels) &&
    isOneOf(value.route, routes) &&
    typeof value.has_session === "boolean" &&
    isStringList(value.urls) &&
    isStringList(value.hosts) &&
    isOneOf(value.status, statuses) &&
    isOptionalString(value.error) &&
    typeof value.blocked_warning === "boolean" &&
    isString(value.blocked_reason) &&
    isString(value.queued_at) &&
    isOptionalString(value.started_at) &&
    isOptionalString(value.finished_at) &&
    Array.isArray(value.runs) &&
    value.runs.every(isRun)
  )
}

export function isScanList(value: unknown): value is Scan[] {
  return Array.isArray(value) && value.every(isScan)
}

function isRefusal(value: unknown): value is Refusal {
  return (
    isRecord(value) &&
    isString(value.host) &&
    typeof value.port === "number" &&
    isString(value.reason)
  )
}

function isExit(value: unknown): value is Exit {
  return (
    isRecord(value) &&
    isString(value.fingerprint) &&
    isString(value.nickname) &&
    isString(value.address)
  )
}

export function isScanView(value: unknown): value is ScanView {
  return (
    isScan(value) &&
    isRecord(value) &&
    Array.isArray(value.refusals) &&
    value.refusals.every(isRefusal) &&
    Array.isArray(value.other_hosts) &&
    value.other_hosts.every(isRefusal) &&
    Array.isArray(value.third_party) &&
    value.third_party.every(isRefusal) &&
    typeof value.coverage_warning === "boolean" &&
    typeof value.certificate_changed === "boolean" &&
    Array.isArray(value.exits) &&
    value.exits.every(isExit)
  )
}

function isFindingLocation(value: unknown): value is FindingLocation {
  return (
    isRecord(value) &&
    isString(value.url) &&
    isOptionalString(value.method) &&
    isOptionalString(value.param) &&
    isOptionalString(value.evidence)
  )
}

function isFinding(value: unknown): value is Finding {
  return (
    isRecord(value) &&
    typeof value.id === "number" &&
    isString(value.fingerprint) &&
    isString(value.scanner) &&
    isString(value.rule_id) &&
    isString(value.host) &&
    isString(value.title) &&
    isOneOf(value.severity, severities) &&
    isOptionalString(value.confidence) &&
    isOptionalNumber(value.cwe) &&
    isOptionalString(value.description) &&
    isOptionalString(value.solution) &&
    (value.references === undefined || isStringList(value.references)) &&
    Array.isArray(value.locations) &&
    value.locations.every(isFindingLocation) &&
    typeof value.location_count === "number" &&
    isOptionalBoolean(value.partial)
  )
}

function isMarkedFinding(value: unknown): value is MarkedFinding {
  return (
    isFinding(value) &&
    isRecord(value) &&
    typeof value.new === "boolean" &&
    typeof value.unknown === "boolean" &&
    typeof value.dismissed === "boolean" &&
    isString(value.dismissal_reason)
  )
}

export function isFindingsView(value: unknown): value is FindingsView {
  return (
    isRecord(value) &&
    typeof value.has_baseline === "boolean" &&
    isOptionalNumber(value.baseline_scan_id) &&
    Array.isArray(value.findings) &&
    value.findings.every(isMarkedFinding) &&
    Array.isArray(value.fixed) &&
    value.fixed.every(isFinding) &&
    typeof value.dismissed_count === "number" &&
    typeof value.coverage_warning === "boolean"
  )
}
