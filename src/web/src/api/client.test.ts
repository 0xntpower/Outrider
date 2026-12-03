import { expect, test, vi } from "vitest"
import { accepted, json, noContent, sentBody, stubApi } from "~/test/api"
import { ApiError, ApiTimeoutError, apiFetch } from "./client"

const isNumber = (value: unknown): value is number => typeof value === "number"
const isNothing = (value: unknown): value is undefined => value === undefined

function headersOf(init: RequestInit | undefined): Headers {
  return new Headers(init?.headers)
}

test("apiFetch answers the guarded JSON body", async () => {
  stubApi({ "GET /api/v1/answer": json(42) })
  await expect(apiFetch("/api/v1/answer", isNumber)).resolves.toBe(42)
})

test("apiFetch sends a JSON body as JSON", async () => {
  const requests = stubApi({ "POST /api/v1/things": json(1, 201) })
  await apiFetch("/api/v1/things", isNumber, { method: "POST", body: JSON.stringify({ a: 1 }) })
  expect(headersOf(requests[0]?.init).get("Content-Type")).toBe("application/json")
  expect(sentBody(requests[0])).toEqual({ a: 1 })
})

test("apiFetch marks every write as JSON, a bodiless one included", async () => {
  // The server's request guard refuses a write without the JSON type.
  const requests = stubApi({
    "POST /api/v1/scans/1/cancel": noContent,
    "DELETE /api/v1/sites/1": noContent,
  })
  await apiFetch("/api/v1/scans/1/cancel", isNothing, { method: "POST" })
  await apiFetch("/api/v1/sites/1", isNothing, { method: "DELETE" })
  for (const request of requests) {
    expect(headersOf(request.init).get("Content-Type")).toBe("application/json")
  }
})

test("apiFetch sends a read without a Content-Type or credentials mode", async () => {
  const requests = stubApi({ "GET /api/v1/answer": json(42) })
  await apiFetch("/api/v1/answer", isNumber)
  expect(headersOf(requests[0]?.init).has("Content-Type")).toBe(false)
  expect(requests[0]?.init?.credentials).toBeUndefined()
  expect(requests[0]?.init?.mode).toBeUndefined()
})

test("apiFetch answers a write with no body as undefined", async () => {
  // A scan's cancel answers 202 with no body.
  stubApi({ "POST /api/v1/scans/1/cancel": accepted })
  await expect(
    apiFetch("/api/v1/scans/1/cancel", isNothing, { method: "POST" }),
  ).resolves.toBeUndefined()
})

test("apiFetch answers a 204 as undefined", async () => {
  stubApi({ "DELETE /api/v1/sites/1": noContent })
  await expect(
    apiFetch("/api/v1/sites/1", isNothing, { method: "DELETE" }),
  ).resolves.toBeUndefined()
})

test("apiFetch gives up after 10 s", async () => {
  const fetch = vi.fn(async (_input: RequestInfo | URL, _init?: RequestInit) => {
    throw new DOMException("The operation timed out.", "TimeoutError")
  })
  vi.stubGlobal("fetch", fetch)
  const timeout = vi.spyOn(AbortSignal, "timeout")
  const error = await apiFetch("/api/v1/answer", isNumber).catch((e: unknown) => e)
  expect(error).toBeInstanceOf(ApiTimeoutError)
  expect(error).toHaveProperty(
    "message",
    "Outrider did not answer within 10 s. Check that it is running, then retry.",
  )
  expect(timeout).toHaveBeenCalledWith(10_000)
  expect(fetch.mock.calls[0]?.[1]?.signal).toBe(timeout.mock.results[0]?.value)
})

test("apiFetch says when the server cannot be reached", async () => {
  vi.stubGlobal(
    "fetch",
    vi.fn(async () => {
      throw new TypeError("Failed to fetch")
    }),
  )
  await expect(apiFetch("/api/v1/answer", isNumber)).rejects.toThrow(
    "Outrider could not be reached. Check that it is running, then retry.",
  )
})

test("apiFetch builds an ApiError from the error body", async () => {
  stubApi({
    "POST /api/v1/sites": json(
      { error: "the site is not valid", fields: { name: "the name is empty" } },
      400,
    ),
  })
  const error = await apiFetch("/api/v1/sites", isNumber, { method: "POST", body: "{}" }).catch(
    (e: unknown) => e,
  )
  expect(error).toBeInstanceOf(ApiError)
  expect(error).toMatchObject({
    status: 400,
    message: "the site is not valid",
    fields: { name: "the name is empty" },
  })
})

test("apiFetch names the status of a refusal that is not the API's, and the next step", async () => {
  // The request guard answers a refusal with its status text, not JSON.
  stubApi({ "GET /api/v1/answer": () => new Response("Forbidden", { status: 403 }) })
  const error = await apiFetch("/api/v1/answer", isNumber).catch((e: unknown) => e)
  expect(error).toBeInstanceOf(ApiError)
  expect(error).toMatchObject({
    status: 403,
    message: "Outrider refused the request with 403. Reload the page, then retry.",
    fields: {},
  })
})

test("apiFetch names the status of a failure that is not the API's, and the next step", async () => {
  // A proxy in front of Outrider answers this way when Outrider is down.
  stubApi({ "GET /api/v1/answer": () => new Response("Bad Gateway", { status: 502 }) })
  const error = await apiFetch("/api/v1/answer", isNumber).catch((e: unknown) => e)
  expect(error).toMatchObject({
    status: 502,
    message: "Outrider answered 502. Check that it is running, then retry.",
  })
})

test("apiFetch replaces the server's internal error with the next step", async () => {
  stubApi({ "GET /api/v1/answer": json({ error: "internal error", fields: {} }, 500) })
  const error = await apiFetch("/api/v1/answer", isNumber).catch((e: unknown) => e)
  expect(error).toMatchObject({
    status: 500,
    message: "Outrider failed on this request. Check its log for the cause, then retry.",
  })
})

test("apiFetch keeps a missing record's 404 to what was not found", async () => {
  // Each page gives its own way back, so the message names no page.
  stubApi({ "GET /api/v1/sites/9": json({ error: "no such site", fields: {} }, 404) })
  const error = await apiFetch("/api/v1/sites/9", isNumber).catch((e: unknown) => e)
  expect(error).toMatchObject({ status: 404, message: "no such site" })
})

test("apiFetch tells a page that asks for a route Outrider lacks to reload", async () => {
  // A page loaded before the server changed asks for a route it no longer has.
  stubApi({ "GET /api/v1/gone": json({ error: "no such API route", fields: {} }, 404) })
  const error = await apiFetch("/api/v1/gone", isNumber).catch((e: unknown) => e)
  expect(error).toMatchObject({
    status: 404,
    message: "no such API route. Reload the page, then retry.",
  })
})

test("apiFetch refuses an answer of the wrong shape", async () => {
  stubApi({ "GET /api/v1/answer": json("forty-two") })
  await expect(apiFetch("/api/v1/answer", isNumber)).rejects.toThrow(
    "Outrider's answer to /api/v1/answer has an unexpected shape. Reload the page, then retry.",
  )
})

test("apiFetch refuses an answer that is not JSON", async () => {
  stubApi({ "GET /api/v1/answer": () => new Response("<html>", { status: 200 }) })
  await expect(apiFetch("/api/v1/answer", isNumber)).rejects.toThrow(
    "Outrider's answer to /api/v1/answer is not JSON. Reload the page, then retry.",
  )
})
