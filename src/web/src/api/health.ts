/** The server's answer on /healthz. */
export interface Health {
  status: string
  version: string
}

// A health check still unanswered by then is a failure the page shows, not a
// skeleton left up for good.
const timeoutMs = 10_000

function isHealth(value: unknown): value is Health {
  return (
    typeof value === "object" &&
    value !== null &&
    "status" in value &&
    typeof value.status === "string" &&
    "version" in value &&
    typeof value.version === "string"
  )
}

/** Fetches /healthz. Throws an Error that says what failed when the server
 *  answers with anything but 200 and a status and version. */
export async function fetchHealth(): Promise<Health> {
  const response = await fetch("/healthz", { signal: AbortSignal.timeout(timeoutMs) })
  if (!response.ok) throw new Error(`The health check answered ${response.status}`)
  const body: unknown = await response.json()
  if (!isHealth(body)) throw new Error("The health check answered without a status and version")
  return body
}
