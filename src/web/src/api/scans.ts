import { apiFetch } from "./client"
import {
  isNothing,
  isScan,
  isScanList,
  isScanView,
  type Level,
  type Route,
  type Scan,
  type ScanStatus,
  type ScanView,
} from "./types"

export const scanKey = (id: number) => ["scans", id] as const

/** Each level's name as the pages show it. */
export const levelNames: Record<Level, string> = { safe: "Safe", attack: "Attack" }

/** Each route's name as the pages show it. */
export const routeNames: Record<Route, string> = { direct: "Direct", tor: "Through Tor" }

/** Whether a scan in status has ended, so it changes no more and a page
 *  stops polling it. */
export const scanEnded = (status: ScanStatus) =>
  status === "completed" || status === "failed" || status === "cancelled"

/** One session header, as the owner pasted it: a credential, such as a
 *  Cookie or an Authorization header. */
export interface SessionHeader {
  name: string
  value: string
}

/** What starting a scan sends. confirm_attack is the owner's word that the
 *  site's owner agreed to an attack scan, and headers is the session, empty
 *  for none. A scan through Tor takes none, and the server refuses one. */
export interface ScanStart {
  level: Level
  route: Route
  confirm_attack: boolean
  headers: SessionHeader[]
}

/** The site's scans, newest first. */
export function listSiteScans(siteId: number): Promise<Scan[]> {
  return apiFetch(`/api/v1/sites/${siteId}/scans`, isScanList)
}

/** Queues a scan of the site. The request holds the session, so it goes
 *  nowhere but this one POST. A refusal is an ApiError with status 400 whose
 *  message names the fix, and names a bad header by its position alone. */
export function startScan(siteId: number, start: ScanStart): Promise<Scan> {
  return apiFetch(`/api/v1/sites/${siteId}/scans`, isScan, {
    method: "POST",
    body: JSON.stringify(start),
  })
}

export function getScan(id: number): Promise<ScanView> {
  return apiFetch(`/api/v1/scans/${id}`, isScanView)
}

/** Asks Outrider to stop the scan, which ends once its scanners have
 *  stopped. A scan that has ended is an ApiError with status 409. */
export function cancelScan(id: number): Promise<undefined> {
  return apiFetch(`/api/v1/scans/${id}/cancel`, isNothing, { method: "POST" })
}

/** The address of the scan's report, a self-contained HTML file the browser
 *  downloads. */
export const exportPath = (id: number) => `/api/v1/scans/${id}/export`
