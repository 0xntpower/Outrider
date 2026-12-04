import { apiFetch } from "./client"
import { type FindingsView, isFindingsView, isNothing } from "./types"

/** The prefix of every scan's findings query. A dismissal holds in every
 *  scan of its site, so a change of one invalidates them all. */
export const findingsKeys = ["findings"] as const

/** The query key of a scan's findings. A scanner's findings are stored when
 *  its run ends, so ended, the number of the scan's runs that have ended,
 *  moves exactly when the findings can have changed, and the findings are
 *  read again then rather than polled. */
export const findingsKey = (scanId: number, ended: number) =>
  [...findingsKeys, scanId, ended] as const

/** The scan's findings, marked against its baseline and the site's
 *  dismissals. */
export function getFindings(scanId: number): Promise<FindingsView> {
  return apiFetch(`/api/v1/scans/${scanId}/findings`, isFindingsView)
}

/** Dismisses the finding with fingerprint on the site, in every scan of it,
 *  with the owner's reason, which may be empty. A reason the server refuses
 *  is an ApiError with status 400 whose fields name it as reason. */
export function dismissFinding(
  siteId: number,
  fingerprint: string,
  reason: string,
): Promise<undefined> {
  return apiFetch(`/api/v1/sites/${siteId}/dismissals`, isNothing, {
    method: "POST",
    body: JSON.stringify({ fingerprint, reason }),
  })
}

/** Lifts the site's dismissal of the finding with fingerprint. */
export function restoreFinding(siteId: number, fingerprint: string): Promise<undefined> {
  return apiFetch(
    `/api/v1/sites/${siteId}/dismissals/${encodeURIComponent(fingerprint)}`,
    isNothing,
    { method: "DELETE" },
  )
}
