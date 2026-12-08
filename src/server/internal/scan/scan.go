// Package scan owns the lifecycle of a scan (HRA 2.1): the scan and
// scanner-run state machines, and the Store that keeps them in the scans,
// scanner_runs and refusals tables, which no other package writes.
//
// A scan starts Queued. MarkRunning moves it to Running, and Finish moves a
// queued or running scan to Completed, Failed or Cancelled, which it never
// leaves. Each scanner's run inside a scan starts RunPending, moves to
// RunRunning, and ends RunCompleted, RunFailed, RunCancelled or RunTimedOut,
// or ends straight from RunPending. No run outlives its scan: Finish, and
// Recover after a restart, end every run the scan still has open.
//
// Service starts and cancels scans, and its worker runs them. View and
// FindingsView compose what a scan's page shows, Report what its export
// shows, and Routes serves all of it under /api/v1.
package scan

import (
	"fmt"
	"strconv"
	"time"

	"outrider/internal/scanner/job"
)

// Status is where a scan stands. The zero value means unset and is not a
// status, so it neither marshals nor parses.
type Status int

// The statuses, in the order a scan moves through them.
const (
	// Queued waits for the scans queued before it to end.
	Queued Status = iota + 1
	// Running has its jobs with the scanners.
	Running
	// Completed ran to its end. Each run records its scanner's own result,
	// so some may have failed.
	Completed
	// Failed could not run or could not finish, and its Error says why.
	Failed
	// Cancelled was stopped by its owner.
	Cancelled
)

var statusNames = [...]string{
	Queued:    "queued",
	Running:   "running",
	Completed: "completed",
	Failed:    "failed",
	Cancelled: "cancelled",
}

// ParseStatus reads the text form: queued, running, completed, failed or
// cancelled. Anything else is an error.
func ParseStatus(s string) (Status, error) {
	for st := Queued; st <= Cancelled; st++ {
		if statusNames[st] == s {
			return st, nil
		}
	}
	return 0, fmt.Errorf("unknown scan status %q", s)
}

func (s Status) valid() bool {
	return s >= Queued && s <= Cancelled
}

// terminal reports whether a scan in s has ended.
func (s Status) terminal() bool {
	return s >= Completed && s <= Cancelled
}

// String returns the text form, or Status(n) for a value that is not a
// status.
func (s Status) String() string {
	if !s.valid() {
		return "Status(" + strconv.Itoa(int(s)) + ")"
	}
	return statusNames[s]
}

// MarshalText returns the text form. It fails on a value that is not a
// status, the unset zero included.
func (s Status) MarshalText() ([]byte, error) {
	if !s.valid() {
		return nil, fmt.Errorf("marshal %v: not a scan status", s)
	}
	return []byte(statusNames[s]), nil
}

// UnmarshalText parses the text form as ParseStatus does, and leaves s
// unchanged on an error.
func (s *Status) UnmarshalText(b []byte) error {
	v, err := ParseStatus(string(b))
	if err != nil {
		return err
	}
	*s = v
	return nil
}

// RunState is where one scanner's run inside a scan stands. The zero value
// means unset and is not a state, so it neither marshals nor parses.
type RunState int

// The run states, in the order a run moves through them.
const (
	// RunPending waits for the worker to hand the scanner its job.
	RunPending RunState = iota + 1
	// RunRunning is with the scanner.
	RunRunning
	// RunCompleted ran to its end.
	RunCompleted
	// RunFailed could not run or could not finish, and its Error says why.
	RunFailed
	// RunCancelled was stopped before it ended, and keeps the findings it
	// had.
	RunCancelled
	// RunTimedOut was stopped at its deadline, and keeps the findings it
	// had.
	RunTimedOut
)

var runStateNames = [...]string{
	RunPending:   "pending",
	RunRunning:   "running",
	RunCompleted: "completed",
	RunFailed:    "failed",
	RunCancelled: "cancelled",
	RunTimedOut:  "timed_out",
}

// ParseRunState reads the text form: pending, running, completed, failed,
// cancelled or timed_out. Anything else is an error.
func ParseRunState(s string) (RunState, error) {
	for rs := RunPending; rs <= RunTimedOut; rs++ {
		if runStateNames[rs] == s {
			return rs, nil
		}
	}
	return 0, fmt.Errorf("unknown run state %q", s)
}

func (s RunState) valid() bool {
	return s >= RunPending && s <= RunTimedOut
}

// terminal reports whether a run in s has ended.
func (s RunState) terminal() bool {
	return s >= RunCompleted && s <= RunTimedOut
}

// String returns the text form, or RunState(n) for a value that is not a
// run state.
func (s RunState) String() string {
	if !s.valid() {
		return "RunState(" + strconv.Itoa(int(s)) + ")"
	}
	return runStateNames[s]
}

// MarshalText returns the text form. It fails on a value that is not a run
// state, the unset zero included.
func (s RunState) MarshalText() ([]byte, error) {
	if !s.valid() {
		return nil, fmt.Errorf("marshal %v: not a run state", s)
	}
	return []byte(runStateNames[s]), nil
}

// UnmarshalText parses the text form as ParseRunState does, and leaves s
// unchanged on an error.
func (s *RunState) UnmarshalText(b []byte) error {
	v, err := ParseRunState(string(b))
	if err != nil {
		return err
	}
	*s = v
	return nil
}

// Run is one scanner's share of a scan. Phase is the scanner's own progress
// text, Version the scanner's version, and Error why the run failed. The
// store stamps StartedAt when the run first reaches RunRunning and
// FinishedAt when it ends, both in UTC. Each stays zero, and out of the JSON,
// until then.
type Run struct {
	Scanner    string    `json:"scanner"`
	State      RunState  `json:"state"`
	Phase      string    `json:"phase,omitempty"`
	Version    string    `json:"version,omitempty"`
	Error      string    `json:"error,omitempty"`
	StartedAt  time.Time `json:"started_at,omitzero"`
	FinishedAt time.Time `json:"finished_at,omitzero"`
}

// Scan is one scan of a site. Route is the way its requests leave. URLs and
// Hosts are the site's start URLs and their hosts as they were when the scan
// was queued, Hosts sorted and each once, so a later edit of the site leaves
// the scan as it ran. HasSession records only that the scan had a session,
// never the session. Error says why a scan failed. BlockedReason says why the
// scan reads as blocked, in sentences for the owner: the probes of a Tor
// scan's start URLs, and on either route a scanner most of whose answers were
// walls. BlockedWarning is set whenever it is not empty, and a scan of any
// status may carry it. RedirectsChecked is set once the scan's start probe put
// every start URL's redirect on record (Store.SetRedirectsChecked), and the
// JSON leaves it out. The times are UTC: QueuedAt is always set, StartedAt
// and FinishedAt stay zero, and out of the JSON, until the scan runs and
// ends. Runs hold one run per scanner, in the order the scan was queued with
// them.
type Scan struct {
	ID               int64     `json:"id"`
	SiteID           int64     `json:"site_id"`
	Level            job.Level `json:"level"`
	Route            Route     `json:"route"`
	HasSession       bool      `json:"has_session"`
	URLs             []string  `json:"urls"`
	Hosts            []string  `json:"hosts"`
	Status           Status    `json:"status"`
	Error            string    `json:"error,omitempty"`
	BlockedWarning   bool      `json:"blocked_warning"`
	BlockedReason    string    `json:"blocked_reason"`
	RedirectsChecked bool      `json:"-"`
	QueuedAt         time.Time `json:"queued_at"`
	StartedAt        time.Time `json:"started_at,omitzero"`
	FinishedAt       time.Time `json:"finished_at,omitzero"`
	Runs             []Run     `json:"runs"`
}

// Refused is one destination egress refused or could not reach during a scan,
// once per host, port and reason (egress logs each at most once per scan), or
// a host and port out of the scan's scope that a start URL redirects to, whose
// Reason names that start URL.
type Refused struct {
	Host   string `json:"host"`
	Port   int    `json:"port"`
	Reason string `json:"reason"`
}
