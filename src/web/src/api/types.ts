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
 *  scan was queued. */
export interface Scan {
  id: number
  site_id: number
  level: Level
  has_session: boolean
  urls: string[]
  hosts: string[]
  status: ScanStatus
  error?: string
  queued_at: string
  started_at?: string
  finished_at?: string
  runs: Run[]
}

/** A destination egress refused during a scan: once per host, port and
 *  reason. */
export interface Refusal {
  host: string
  port: number
  reason: string
}

/** A scan as its page shows it. refusals are sorted by host, port and
 *  reason, and coverage_warning is set when there is any, since each one is
 *  part of what the site serves that the scanners could not reach. */
export interface ScanView extends Scan {
  refusals: Refusal[]
  coverage_warning: boolean
}

const levels: readonly string[] = ["safe", "attack"] satisfies Level[]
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

const isStringList = (value: unknown) => Array.isArray(value) && value.every(isString)

const isOneOf = (value: unknown, names: readonly string[]) =>
  isString(value) && names.includes(value)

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
    typeof value.has_session === "boolean" &&
    isStringList(value.urls) &&
    isStringList(value.hosts) &&
    isOneOf(value.status, statuses) &&
    isOptionalString(value.error) &&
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

export function isScanView(value: unknown): value is ScanView {
  return (
    isScan(value) &&
    isRecord(value) &&
    Array.isArray(value.refusals) &&
    value.refusals.every(isRefusal) &&
    typeof value.coverage_warning === "boolean"
  )
}
