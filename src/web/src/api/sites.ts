import { apiFetch } from "./client"
import { isScanList, isSite, isSiteList, type Scan, type Site } from "./types"

// Query keys nest under the sites list, so invalidating sitesKey reaches
// every site and its scans.
export const sitesKey = ["sites"] as const
export const siteKey = (id: number) => ["sites", id] as const
export const siteScansKey = (id: number) => ["sites", id, "scans"] as const

/** What the site form sends: the name, and the start URLs in its order. */
export interface SiteDraft {
  name: string
  urls: string[]
}

const isNothing = (value: unknown): value is undefined => value === undefined

export function listSites(): Promise<Site[]> {
  return apiFetch("/api/v1/sites", isSiteList)
}

export function getSite(id: number): Promise<Site> {
  return apiFetch(`/api/v1/sites/${id}`, isSite)
}

export function createSite(draft: SiteDraft): Promise<Site> {
  return apiFetch("/api/v1/sites", isSite, { method: "POST", body: JSON.stringify(draft) })
}

export function updateSite(id: number, draft: SiteDraft): Promise<Site> {
  return apiFetch(`/api/v1/sites/${id}`, isSite, { method: "PUT", body: JSON.stringify(draft) })
}

/** Deletes the site with its scans. A site with a scan queued or running is
 *  an ApiError with status 409. */
export function deleteSite(id: number): Promise<undefined> {
  return apiFetch(`/api/v1/sites/${id}`, isNothing, { method: "DELETE" })
}

/** The site's scans, newest first. */
export function listSiteScans(id: number): Promise<Scan[]> {
  return apiFetch(`/api/v1/sites/${id}/scans`, isScanList)
}
