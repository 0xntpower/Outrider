import { isErrorBody } from "./types"

// A request still unanswered by then is a failure the page shows, not a
// skeleton left up for good.
const timeoutMs = 10_000

/** An error answer from Outrider: its status, its message, and what is wrong
 *  with each request field it names, keyed as the server keys them. */
export class ApiError extends Error {
  status: number
  fields: Record<string, string>

  constructor(status: number, message: string, fields: Record<string, string>) {
    super(message)
    this.name = "ApiError"
    this.status = status
    this.fields = fields
  }
}

/**
 * Sends a request to Outrider's API and answers its JSON body once guard
 * accepts it, or undefined for a 204. A write, any method but GET, goes out
 * marked as JSON whether it has a body or not, since the server's request
 * guard refuses a write that is not. The request gives up after 10 s.
 *
 * Throws an ApiError for an error answer, with the server's message and
 * fields when it sent its error body, and an Error that names the next step
 * when Outrider cannot be reached, does not answer in time, or answers with
 * a body that is not the expected JSON.
 */
export async function apiFetch<T>(
  path: string,
  guard: (v: unknown) => v is T,
  init?: RequestInit,
): Promise<T> {
  const headers = new Headers(init?.headers)
  if ((init?.method ?? "GET") !== "GET") headers.set("Content-Type", "application/json")
  let response: Response
  try {
    response = await fetch(path, { ...init, headers, signal: AbortSignal.timeout(timeoutMs) })
  } catch (error) {
    if (error instanceof DOMException && error.name === "TimeoutError") {
      throw new Error("Outrider did not answer within 10 s. Check that it is running, then retry.")
    }
    // fetch rejects with a TypeError when the request never got an answer.
    if (error instanceof TypeError) {
      throw new Error("Outrider could not be reached. Check that it is running, then retry.")
    }
    throw error
  }
  const body = await readBody(response)
  if (!response.ok) {
    if (isErrorBody(body)) throw new ApiError(response.status, body.error, body.fields)
    throw new ApiError(response.status, `Outrider answered ${response.status}.`, {})
  }
  if (body === notJSON) throw new Error(`Outrider's answer to ${path} is not JSON.`)
  if (!guard(body)) throw new Error(`Outrider's answer to ${path} has an unexpected shape.`)
  return body
}

const notJSON = Symbol("not JSON")

/** The JSON body of response, undefined when it has none, or notJSON. */
async function readBody(response: Response): Promise<unknown> {
  if (response.status === 204) return undefined
  try {
    return await response.json()
  } catch {
    // An error answer from the request guard is its status text, and a
    // success that is not JSON is a fault the caller names.
    return notJSON
  }
}
