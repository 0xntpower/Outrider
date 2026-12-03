import { describe, expect, test } from "vitest"
import { isHealth, isScan, isScanList, isScanView, isSite, isSiteList } from "./types"

const site = {
  id: 1,
  name: "Example",
  urls: ["https://example.com/"],
  hosts: ["example.com"],
  created_at: "2026-12-01T10:00:00Z",
}

// A queued scan: its runs and the scan itself have no start or end yet, and
// the server leaves unset times out of the JSON.
const queued = {
  id: 7,
  site_id: 1,
  level: "safe",
  has_session: false,
  urls: ["https://example.com/"],
  hosts: ["example.com"],
  status: "queued",
  queued_at: "2026-12-01T10:00:00Z",
  runs: [{ scanner: "zap", state: "pending" }],
}

const ended = {
  ...queued,
  level: "attack",
  status: "failed",
  error: "Outrider restarted mid-scan",
  started_at: "2026-12-01T10:01:00Z",
  finished_at: "2026-12-01T10:20:00Z",
  runs: [
    {
      scanner: "zap",
      state: "timed_out",
      phase: "active scan 40%",
      version: "2.16.0",
      started_at: "2026-12-01T10:01:00Z",
      finished_at: "2026-12-01T10:20:00Z",
    },
    { scanner: "nuclei", state: "failed", error: "runner restarted" },
  ],
}

test("isHealth takes the health check's answer", () => {
  expect(isHealth({ status: "ok", version: "0.1.0" })).toBe(true)
  expect(isHealth({ status: "ok" })).toBe(false)
})

describe("isSite", () => {
  test("takes a site", () => {
    expect(isSite(site)).toBe(true)
    expect(isSiteList([site, { ...site, id: 2 }])).toBe(true)
    expect(isSiteList([])).toBe(true)
  })

  test.each([
    ["a missing creation time", { ...site, created_at: undefined }],
    ["an id that is text", { ...site, id: "1" }],
    ["a URL that is not text", { ...site, urls: [1] }],
    ["hosts that are not a list", { ...site, hosts: "example.com" }],
    ["null", null],
  ])("refuses %s", (_name, value) => {
    expect(isSite(value)).toBe(false)
  })

  test("refuses a list with one bad site", () => {
    expect(isSiteList([site, { ...site, name: 3 }])).toBe(false)
    expect(isSiteList(site)).toBe(false)
  })
})

describe("isScan", () => {
  test("takes a queued scan without its unset times", () => {
    expect(isScan(queued)).toBe(true)
  })

  test("takes an ended scan with every optional field", () => {
    expect(isScan(ended)).toBe(true)
    expect(isScanList([queued, ended])).toBe(true)
  })

  test.each(["queued", "running", "completed", "failed", "cancelled"])(
    "takes the status %s",
    (status) => {
      expect(isScan({ ...queued, status })).toBe(true)
    },
  )

  test.each(["pending", "running", "completed", "failed", "cancelled", "timed_out"])(
    "takes the run state %s",
    (state) => {
      expect(isScan({ ...queued, runs: [{ scanner: "zap", state }] })).toBe(true)
    },
  )

  test.each([
    ["an unknown status", { ...queued, status: "paused" }],
    ["an unknown level", { ...queued, level: "active" }],
    ["an unknown run state", { ...queued, runs: [{ scanner: "zap", state: "done" }] }],
    ["a missing queue time", { ...queued, queued_at: undefined }],
    ["a start time that is not text", { ...queued, started_at: 5 }],
    ["an error that is not text", { ...queued, error: false }],
    ["a session flag that is not a boolean", { ...queued, has_session: "no" }],
    [
      "a run phase that is not text",
      { ...queued, runs: [{ scanner: "zap", state: "running", phase: 1 }] },
    ],
    ["runs that are not a list", { ...queued, runs: undefined }],
  ])("refuses %s", (_name, value) => {
    expect(isScan(value)).toBe(false)
  })
})

describe("isScanView", () => {
  const view = {
    ...ended,
    refusals: [{ host: "cdn.example.net", port: 443, reason: "host out of scope" }],
    coverage_warning: true,
  }

  test("takes a scan with the destinations egress refused", () => {
    expect(isScanView(view)).toBe(true)
  })

  test("takes a scan with no refusals", () => {
    expect(isScanView({ ...queued, refusals: [], coverage_warning: false })).toBe(true)
  })

  test.each([
    ["missing refusals", { ...view, refusals: undefined }],
    ["a missing coverage warning", { ...view, coverage_warning: undefined }],
    ["a port that is text", { ...view, refusals: [{ ...view.refusals[0], port: "443" }] }],
    ["a refusal without a reason", { ...view, refusals: [{ host: "cdn.example.net", port: 443 }] }],
    ["a scan that is not valid", { ...view, status: "paused" }],
  ])("refuses %s", (_name, value) => {
    expect(isScanView(value)).toBe(false)
  })
})
