import { vi } from "vitest"

/** Answers one request to the fake API. */
export type Handler = (init: RequestInit | undefined) => Response | Promise<Response>

/** A request the page made, as the fake API saw it. */
export type SentRequest = { method: string; path: string; init: RequestInit | undefined }

/** A response that never comes, for a view held in its loading state. */
export const pending: Handler = () => new Promise<Response>(() => undefined)

/** A JSON answer. */
export const json =
  (body: unknown, status = 200): Handler =>
  () =>
    Response.json(body, { status })

/** An empty 204 answer. */
export const noContent: Handler = () => new Response(null, { status: 204 })

/** An empty 202 answer, as a scan's cancel gets. */
export const accepted: Handler = () => new Response(null, { status: 202 })

/**
 * Stubs fetch with a fake API whose routes are keyed "METHOD /path". The
 * health check and the sites list, which the shell's rail reads on every
 * page, stay unanswered unless a test routes them. A request no route names
 * fails, so a test never passes on a request it did not expect. Returns the
 * requests in the order they were made.
 */
export function stubApi(routes: Record<string, Handler>): SentRequest[] {
  const all: Record<string, Handler> = {
    "GET /healthz": pending,
    "GET /api/v1/sites": pending,
    ...routes,
  }
  const requests: SentRequest[] = []
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const method = init?.method ?? "GET"
      const path = String(input)
      requests.push({ method, path, init })
      const handler = all[`${method} ${path}`]
      if (handler === undefined) throw new Error(`unexpected request ${method} ${path}`)
      return handler(init)
    }),
  )
  return requests
}

/** The JSON body a request sent. */
export function sentBody(request: SentRequest | undefined): unknown {
  const body = request?.init?.body
  if (typeof body !== "string") throw new Error("the request sent no JSON body")
  return JSON.parse(body)
}
