import { isErrorBody } from "./types"

// A request still unanswered by then is a failure the page shows, not a
// skeleton left up for good.
const timeoutMs = 10_000

/** An error answer from Outrider: its status, a message for the owner that
 *  names the next step, and what is wrong with each request field it names,
 *  keyed as the server keys them. */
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

/** Outrider did not answer within the timeout. A retry would wait as long
 *  again, so queries do not retry it. */
export class ApiTimeoutError extends Error {
  constructor() {
    super("Outrider did not answer within 10 s. Check that it is running, then retry.")
    this.name = "ApiTimeoutError"
  }
}

/**
 * Sends a request to Outrider's API and answers its JSON body once guard
 * accepts it, or undefined for an answer with no body. A write, any method
 * but GET, goes out marked as JSON whether it has a body or not, since the
 * server's request guard refuses a write that is not. The request gives up
 * after 10 s.
 *
 * Every error it throws has a message for the owner that names the next
 * step, except a missing record's 404, whose step is the page's own way back:
 * an ApiError for an error answer (see answerMessage), an ApiTimeoutError
 * when no answer came in time, and an Error when Outrider cannot be reached
 * or answers with a body that is not the expected JSON.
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
    if (error instanceof DOMException && error.name === "TimeoutError") throw new ApiTimeoutError()
    // fetch rejects with a TypeError when the request never got an answer.
    if (error instanceof TypeError) {
      throw new Error("Outrider could not be reached. Check that it is running, then retry.")
    }
    throw error
  }
  const body = await readBody(response)
  if (!response.ok) {
    const fields = isErrorBody(body) ? body.fields : {}
    throw new ApiError(response.status, answerMessage(response.status, body), fields)
  }
  // A body the UI cannot read is most likely a page loaded before the server
  // changed, which a reload replaces.
  if (body === notJSON) {
    throw new Error(`Outrider's answer to ${path} is not JSON. Reload the page, then retry.`)
  }
  if (!guard(body)) {
    throw new Error(
      `Outrider's answer to ${path} has an unexpected shape. Reload the page, then retry.`,
    )
  }
  return body
}

// The message of the server's 404 for a GET under /api/ that no route takes
// (noSuchRoute in cmd/outrider). Only a page older than the server asks for
// one, and a reload fetches the current page.
const noSuchRoute = "no such API route"

/**
 * The owner's message for an error answer with status and body. A refusal in
 * the API's error body keeps the server's message, which names the fix. A
 * record that is gone (404) keeps the server's message too, which names what
 * was not found, and the page's own way back is the step. A route that is
 * gone adds the reload. The API's 5xx says only "internal error", so it
 * becomes where to look. An answer without the error body came from something
 * in front of the API: the request guard refusing a request (4xx), or a proxy
 * whose upstream is down (5xx).
 */
function answerMessage(status: number, body: unknown): string {
  if (status >= 500) {
    return isErrorBody(body)
      ? "Outrider failed on this request. Check its log for the cause, then retry."
      : `Outrider answered ${status}. Check that it is running, then retry.`
  }
  if (!isErrorBody(body)) {
    return `Outrider refused the request with ${status}. Reload the page, then retry.`
  }
  if (status === 404 && body.error === noSuchRoute) {
    return `${noSuchRoute}. Reload the page, then retry.`
  }
  return body.error
}

const notJSON = Symbol("not JSON")

/** The JSON body of response, undefined when it has none (a 204, or a 202
 *  such as a scan's cancel), or notJSON. */
async function readBody(response: Response): Promise<unknown> {
  const text = await response.text()
  if (text === "") return undefined
  try {
    return JSON.parse(text)
  } catch {
    // An error answer from the request guard is its status text, and a
    // success that is not JSON is a fault the caller names.
    return notJSON
  }
}
