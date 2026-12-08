import { describe, expect, test } from "vitest"
import {
  isFindingsView,
  isHealth,
  isScan,
  isScanList,
  isScanView,
  isSite,
  isSiteList,
} from "./types"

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
  route: "direct",
  has_session: false,
  urls: ["https://example.com/"],
  hosts: ["example.com"],
  status: "queued",
  blocked_warning: false,
  blocked_reason: "",
  queued_at: "2026-12-01T10:00:00Z",
  runs: [{ scanner: "zap", state: "pending" }],
}

const ended = {
  ...queued,
  level: "attack",
  route: "tor",
  status: "failed",
  blocked_warning: true,
  blocked_reason: "Blocked through Tor at the end: https://example.com/.",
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

  test.each(["direct", "tor"])("takes the route %s", (route) => {
    expect(isScan({ ...queued, route })).toBe(true)
  })

  test.each([
    ["an unknown status", { ...queued, status: "paused" }],
    ["an unknown level", { ...queued, level: "active" }],
    ["a missing route", { ...queued, route: undefined }],
    ["an unknown route", { ...queued, route: "onion" }],
    ["a missing blocked warning", { ...queued, blocked_warning: undefined }],
    ["a blocked warning that is text", { ...queued, blocked_warning: "no" }],
    ["a missing blocked reason", { ...queued, blocked_reason: undefined }],
    ["a blocked reason that is not text", { ...queued, blocked_reason: null }],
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
    refusals: [{ host: "example.com", port: 443, reason: "unreachable" }],
    other_hosts: [{ host: "api.example.com", port: 443, reason: "host out of scope" }],
    third_party: [{ host: "cdn.example.net", port: 443, reason: "host out of scope" }],
    coverage_warning: true,
    certificate_changed: true,
    exits: [{ fingerprint: "A".repeat(40), nickname: "exit1", address: "198.51.100.7" }],
  }

  test("takes a scan with the destinations egress refused and the Tor exits it used", () => {
    expect(isScanView(view)).toBe(true)
  })

  test("takes a scan with no refusals and no exits", () => {
    const none = {
      ...queued,
      refusals: [],
      other_hosts: [],
      third_party: [],
      coverage_warning: false,
      certificate_changed: false,
      exits: [],
    }
    expect(isScanView(none)).toBe(true)
  })

  test.each([
    ["missing refusals", { ...view, refusals: undefined }],
    ["missing other hosts of the site", { ...view, other_hosts: undefined }],
    ["other hosts of the site that are not a list", { ...view, other_hosts: {} }],
    [
      "another host of the site without a port",
      { ...view, other_hosts: [{ host: "a.example.com", reason: "host out of scope" }] },
    ],
    ["missing other sites' hosts", { ...view, third_party: undefined }],
    ["other sites' hosts that are not a list", { ...view, third_party: {} }],
    ["another site's host without a reason", { ...view, third_party: [{ host: "a.example" }] }],
    ["a missing coverage warning", { ...view, coverage_warning: undefined }],
    ["a port that is text", { ...view, refusals: [{ ...view.refusals[0], port: "443" }] }],
    ["a refusal without a reason", { ...view, refusals: [{ host: "cdn.example.net", port: 443 }] }],
    ["a missing certificate flag", { ...view, certificate_changed: undefined }],
    ["a certificate flag that is text", { ...view, certificate_changed: "yes" }],
    ["missing exits", { ...view, exits: undefined }],
    ["exits that are not a list", { ...view, exits: {} }],
    ["an exit without a fingerprint", { ...view, exits: [{ nickname: "a", address: "" }] }],
    ["an exit without a nickname", { ...view, exits: [{ fingerprint: "A", address: "" }] }],
    ["an exit without an address", { ...view, exits: [{ fingerprint: "A", nickname: "a" }] }],
    ["a scan that is not valid", { ...view, status: "paused" }],
  ])("refuses %s", (_name, value) => {
    expect(isScanView(value)).toBe(false)
  })
})

describe("isFindingsView", () => {
  // A finding with every optional field, as the server sends one.
  const full = {
    id: 31,
    fingerprint: "a".repeat(64),
    scanner: "zap",
    rule_id: "40012",
    host: "example.com",
    title: "Cross Site Scripting (Reflected)",
    severity: "high",
    confidence: "medium",
    cwe: 79,
    description: "The page echoes the parameter.",
    solution: "Encode the output.",
    references: ["https://owasp.org/www-community/attacks/xss/"],
    locations: [
      { url: "https://example.com/search", method: "GET", param: "q", evidence: "<script>" },
    ],
    location_count: 4,
    partial: true,
    new: true,
    unknown: false,
    dismissed: false,
    dismissal_reason: "",
  }
  // The server leaves the empty optional fields out of the JSON.
  const bare = {
    id: 32,
    fingerprint: "b".repeat(64),
    scanner: "testssl",
    rule_id: "BREACH",
    host: "example.com",
    title: "BREACH",
    severity: "medium",
    locations: [{ url: "https://example.com/" }],
    location_count: 1,
    new: false,
    unknown: true,
    dismissed: true,
    dismissal_reason: "Compression is off at the CDN",
  }
  const {
    new: _new,
    unknown: _unknown,
    dismissed: _dismissed,
    dismissal_reason: _reason,
    ...fixed
  } = full
  const view = {
    has_baseline: true,
    baseline_scan_id: 7,
    findings: [full, bare],
    fixed: [fixed],
    dismissed_count: 1,
    coverage_warning: false,
  }

  test("takes a scan's findings compared with a baseline", () => {
    expect(isFindingsView(view)).toBe(true)
  })

  test("takes findings with no baseline, which leaves its id out", () => {
    expect(
      isFindingsView({
        has_baseline: false,
        findings: [],
        fixed: [],
        dismissed_count: 0,
        coverage_warning: true,
      }),
    ).toBe(true)
  })

  test.each(["critical", "high", "medium", "low", "info"])("takes the severity %s", (severity) => {
    expect(isFindingsView({ ...view, findings: [{ ...full, severity }] })).toBe(true)
  })

  test.each([
    ["an unknown severity", { ...view, findings: [{ ...full, severity: "severe" }] }],
    ["a finding without its marks", { ...view, findings: [fixed] }],
    ["a CWE that is text", { ...view, findings: [{ ...full, cwe: "79" }] }],
    ["references that are not text", { ...view, findings: [{ ...full, references: [1] }] }],
    ["a location without a URL", { ...view, findings: [{ ...full, locations: [{}] }] }],
    ["a missing location count", { ...view, findings: [{ ...full, location_count: undefined }] }],
    ["a partial mark that is text", { ...view, findings: [{ ...full, partial: "yes" }] }],
    ["a reason that is not text", { ...view, findings: [{ ...bare, dismissal_reason: null }] }],
    ["a fixed finding that is not valid", { ...view, fixed: [{ ...fixed, title: undefined }] }],
    ["a baseline id that is text", { ...view, baseline_scan_id: "7" }],
    ["a missing dismissed count", { ...view, dismissed_count: undefined }],
    ["a missing coverage warning", { ...view, coverage_warning: undefined }],
    ["a coverage warning that is text", { ...view, coverage_warning: "true" }],
    ["missing findings", { ...view, findings: undefined }],
  ])("refuses %s", (_name, value) => {
    expect(isFindingsView(value)).toBe(false)
  })
})
