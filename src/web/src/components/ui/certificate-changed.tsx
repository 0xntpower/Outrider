import { Alert, AlertDescription, AlertTitle } from "~/components/primitives/alert"

/** That the certificate a scan saw differs from the one the site's earlier
 *  scans saw, on either route, with what can cause it, as the scan page and
 *  the site page's latest completed scan both show it. A warn alert, since a
 *  Tor exit that intercepts the connection is one cause. */
export function CertificateChanged() {
  return (
    <Alert variant="warn">
      <AlertTitle>Certificate changed</AlertTitle>
      <AlertDescription>
        The certificate this scan saw differs from the one the site's earlier scans saw. A renewal
        does this, and so can a Tor exit that intercepts the connection, so check when the site's
        certificate was issued.
      </AlertDescription>
    </Alert>
  )
}
