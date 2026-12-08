package scan_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"outrider/internal/egress"
	"outrider/internal/finding"
	"outrider/internal/platform/safego"
	"outrider/internal/platform/torcontrol"
	"outrider/internal/scan"
	"outrider/internal/scanner/job"
	"outrider/internal/scanner/nuclei"
	"outrider/internal/scanner/testssl"
	"outrider/internal/scanner/zap"
	"outrider/internal/site"
)

// The worker's settings in these tests, which are the production values.
const (
	poll        = time.Second
	stall       = 4 * time.Minute
	grace       = 4 * time.Minute
	proxy       = "http://outrider-egress:3128"
	torProxy    = "http://outrider-egress-tor:3128"
	exitSample  = 15 * time.Second
	probeWait   = 10 * time.Minute
	toolVersion = "fake 1.0"
	// runnerSilence is the most a well-behaved runner goes without writing a
	// status, as Config's godoc derives it: a heartbeat (5 s) and SIGTERM's
	// grace (30 s) in cmd/outrider-runner, then outputDrain (5 s) and
	// findingsTimeout (2 min) in scanner/runner.
	runnerSilence = 5*time.Second + 30*time.Second + 5*time.Second + 2*time.Minute
)

// names are the scanners the tests' service is wired with, sorted by name,
// the order the service queues their runs.
var names = []string{nuclei.Name, testssl.Name, zap.Name}

var testConfig = scan.Config{Poll: poll, Stall: stall, Grace: grace, ExitSample: exitSample, ProbeWait: probeWait}

// These tests run the worker inside a synctest bubble, so its Poll, Stall and
// Grace pass on the fake clock. The database is a real SQLite file: its calls
// are file syscalls that return, and database/sql's own goroutines block on
// channels of the bubble, so synctest.Wait still sees the worker settle.

// recorder keeps, in order, what the service did to the fake scanners and the
// fake scope, so a test can check the order of its steps.
type recorder struct {
	mu     sync.Mutex
	events []string
}

func (r *recorder) add(event string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, event)
}

// matching returns the events that start with one of prefixes, in order.
func (r *recorder) matching(prefixes ...string) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]string, 0, len(r.events))
	for _, e := range r.events {
		if slices.ContainsFunc(prefixes, func(p string) bool { return strings.HasPrefix(e, p) }) {
			out = append(out, e)
		}
	}
	return out
}

// fakeScanner is a scanner's job directory in memory. The test plays the
// runner, writing the status and findings of the job submitted last.
type fakeScanner struct {
	name string
	rec  *recorder

	mu        sync.Mutex
	jobs      []job.Job
	status    job.Status
	hasStatus bool
	found     []finding.Finding
	hasFound  bool
	cancels   int
	clears    int
	// statusErr, when set, is what reading the status fails with.
	statusErr error
	// clearErr, when set, is what clearing the directory fails with.
	clearErr error
}

func (f *fakeScanner) Submit(j job.Job) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.jobs = append(f.jobs, j)
	f.rec.add("submit " + j.ID)
	return nil
}

func (f *fakeScanner) Status() (job.Status, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.statusErr != nil {
		return job.Status{}, false, f.statusErr
	}
	return f.status, f.hasStatus, nil
}

// failStatus makes reading the status fail with err, or work again for nil.
func (f *fakeScanner) failStatus(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.statusErr = err
}

func (f *fakeScanner) Findings() ([]finding.Finding, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.hasFound {
		return nil, fmt.Errorf("findings of %s: %w", f.name, fs.ErrNotExist)
	}
	return slices.Clone(f.found), nil
}

func (f *fakeScanner) Cancel() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cancels++
	f.rec.add("cancel " + f.name)
	return nil
}

func (f *fakeScanner) Clear() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.clearErr != nil {
		return f.clearErr
	}
	f.status, f.hasStatus, f.found, f.hasFound = job.Status{}, false, nil, false
	f.clears++
	f.rec.add("clear " + f.name)
	return nil
}

// failClear makes clearing the directory fail with err.
func (f *fakeScanner) failClear(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.clearErr = err
}

// submitted returns every job the service submitted, oldest first.
func (f *fakeScanner) submitted() []job.Job {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.jobs)
}

// cancelled returns how many times the service asked the job to stop.
func (f *fakeScanner) cancelled() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.cancels
}

// cleared returns how many times the service cleared the directory.
func (f *fakeScanner) cleared() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.clears
}

// report writes a running status with phase, as a runner's heartbeat does.
func (f *fakeScanner) report(t *testing.T, phase string) {
	t.Helper()
	f.write(t, job.Status{State: job.Running, Phase: phase})
}

// end writes the job's findings, then its final status, in the runner's
// order.
func (f *fakeScanner) end(t *testing.T, st job.State, errText string, found ...finding.Finding) {
	t.Helper()
	f.mu.Lock()
	f.found, f.hasFound = found, true
	f.mu.Unlock()
	f.write(t, job.Status{State: st, Error: errText})
}

// endObserved ends the job in st, with no findings, and a final status that
// counts answers.
func (f *fakeScanner) endObserved(t *testing.T, st job.State, answers job.Answers) {
	t.Helper()
	f.mu.Lock()
	f.found, f.hasFound = nil, true
	f.mu.Unlock()
	f.write(t, job.Status{State: st, Observed: &job.Observations{Answers: &answers}})
}

// endCertified ends the job in st, with no findings, and a final status that
// reports certs as the certificates the site served.
func (f *fakeScanner) endCertified(t *testing.T, st job.State, certs ...job.Certificate) {
	t.Helper()
	f.mu.Lock()
	f.found, f.hasFound = nil, true
	f.mu.Unlock()
	f.write(t, job.Status{State: st, Observed: &job.Observations{Certificates: certs}})
}

// restarted writes the final status a runner gives a job it found unfinished
// at its start: failed, with no version and no findings.
func (f *fakeScanner) restarted(t *testing.T) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.jobs) == 0 {
		t.Fatalf("%s has no job to report on", f.name)
	}
	f.status = job.Status{JobID: f.jobs[len(f.jobs)-1].ID, State: job.Failed, Error: "runner restarted", UpdatedAt: time.Now().UTC()}
	f.hasStatus = true
}

// writeStale leaves the final status and the findings of another job, as a
// runner's write racing the server's clear of the directory can.
func (f *fakeScanner) writeStale(jobID string, found ...finding.Finding) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.found, f.hasFound = found, true
	f.status = job.Status{JobID: jobID, State: job.Completed, Version: toolVersion, UpdatedAt: time.Now().UTC()}
	f.hasStatus = true
}

// write writes s as the status of the job submitted last, stamped now.
func (f *fakeScanner) write(t *testing.T, s job.Status) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.jobs) == 0 {
		t.Fatalf("%s has no job to report on", f.name)
	}
	s.JobID, s.Version, s.UpdatedAt = f.jobs[len(f.jobs)-1].ID, toolVersion, time.Now().UTC()
	f.status, f.hasStatus = s, true
}

// fakeScope is one lane's scope file and egress's refusal log in memory. Its
// events name the lane, direct or tor.
type fakeScope struct {
	name string
	rec  *recorder

	mu        sync.Mutex
	published []egress.Scope
	isLive    bool
	refused   map[int64][]egress.Refusal
	// clearErr, when set, is what clearing the scope fails with.
	clearErr error
}

func newFakeScope(name string, rec *recorder) *fakeScope {
	return &fakeScope{name: name, rec: rec, refused: make(map[int64][]egress.Refusal)}
}

func (f *fakeScope) Publish(s egress.Scope) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.published = append(f.published, s)
	f.isLive = true
	f.rec.add("publish " + f.name + " " + strconv.FormatInt(s.ScanID, 10))
	return nil
}

func (f *fakeScope) Clear() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.clearErr != nil {
		return f.clearErr
	}
	f.isLive = false
	f.rec.add("clear " + f.name + " scope")
	return nil
}

func (f *fakeScope) Refusals(scanID int64) ([]egress.Refusal, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rec.add("refusals " + f.name + " " + strconv.FormatInt(scanID, 10))
	return slices.Clone(f.refused[scanID]), nil
}

// failClear makes clearing the scope fail with err.
func (f *fakeScope) failClear(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.clearErr = err
}

// refuse logs rs under their scans, as egress does.
func (f *fakeScope) refuse(rs ...egress.Refusal) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, r := range rs {
		f.refused[r.ScanID] = append(f.refused[r.ScanID], r)
	}
}

// last returns the scope published last.
func (f *fakeScope) last(t *testing.T) egress.Scope {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.published) == 0 {
		t.Fatal("no scope was published")
	}
	return f.published[len(f.published)-1]
}

// live reports whether a scope is published.
func (f *fakeScope) live() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.isLive
}

// probeCall is one call of a fakeProber's Probe.
type probeCall struct {
	ScanID int64             `json:"scan_id"`
	Round  egress.ProbeRound `json:"round"`
	URLs   []string          `json:"urls"`
}

// fakeProber is one lane's probes of a scan's start URLs, in memory. Its
// events are "probe <lane> <round> <scan id>". A round answers every URL 200,
// not blocked, unless the test set its answers, its error, or that it holds
// until its context ends or the test releases it.
type fakeProber struct {
	name string
	rec  *recorder

	mu      sync.Mutex
	answers map[egress.ProbeRound]map[string]egress.ProbeResult
	errs    map[egress.ProbeRound]error
	// gates are the held rounds, each open until released.
	gates map[egress.ProbeRound]chan struct{}
	calls []probeCall
}

func newFakeProber(name string, rec *recorder) *fakeProber {
	return &fakeProber{
		name: name, rec: rec, answers: make(map[egress.ProbeRound]map[string]egress.ProbeResult),
		errs: make(map[egress.ProbeRound]error), gates: make(map[egress.ProbeRound]chan struct{}),
	}
}

func (f *fakeProber) Probe(ctx context.Context, scanID int64, round egress.ProbeRound, urls []string) ([]egress.ProbeResult, error) {
	f.mu.Lock()
	f.calls = append(f.calls, probeCall{ScanID: scanID, Round: round, URLs: slices.Clone(urls)})
	f.rec.add("probe " + f.name + " " + string(round) + " " + strconv.FormatInt(scanID, 10))
	gate := f.gates[round]
	f.mu.Unlock()
	if gate != nil {
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("wait for the %s probe of scan %d: %w", round, scanID, ctx.Err())
		case <-gate:
		}
	}
	f.mu.Lock()
	answers, err := f.answers[round], f.errs[round]
	f.mu.Unlock()
	if err != nil {
		return nil, err
	}
	out := make([]egress.ProbeResult, 0, len(urls))
	for _, u := range urls {
		r, ok := answers[u]
		if !ok {
			r = egress.ProbeResult{Status: http.StatusOK}
		}
		r.URL = u
		out = append(out, r)
	}
	return out, nil
}

// answer makes round answer each of rs for its URL.
func (f *fakeProber) answer(round egress.ProbeRound, rs ...egress.ProbeResult) {
	f.mu.Lock()
	defer f.mu.Unlock()
	byURL := make(map[string]egress.ProbeResult, len(rs))
	for _, r := range rs {
		byURL[r.URL] = r
	}
	f.answers[round] = byURL
}

// fail makes round fail with err.
func (f *fakeProber) fail(round egress.ProbeRound, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.errs[round] = err
}

// hold makes round wait until its context ends, as a probe egress never
// answers does, or until release.
func (f *fakeProber) hold(round egress.ProbeRound) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.gates[round] = make(chan struct{})
}

// release lets a held round answer, the one waiting and every later one.
func (f *fakeProber) release(round egress.ProbeRound) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if gate, ok := f.gates[round]; ok {
		close(gate)
		delete(f.gates, round)
	}
}

// probed returns every call of Probe, oldest first.
func (f *fakeProber) probed() []probeCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.calls)
}

// fakeTor is Tor's control socket in memory. Its events are "tor ready",
// "tor exits" and "tor newnym". A call under a context that has ended fails,
// as the real client's dial does, and its event is "tor cancelled" and the
// call's name instead.
type fakeTor struct {
	rec *recorder

	mu       sync.Mutex
	ready    bool
	readyErr error
	// exits, or exitsErr when set, is what Exits answers.
	exits    []torcontrol.Exit
	exitsErr error
	// isolations are the nonces Exits was asked for, in order.
	isolations []string
	calls      int
	// duringExits, when set, runs inside each call of Exits before it looks
	// at its context, as a stop that lands during the read.
	duringExits func()
	// readyGate, when set, holds each call of Ready until it is closed or
	// the call's context ends, as a control socket that hangs does.
	readyGate chan struct{}
}

func (f *fakeTor) Ready(ctx context.Context) (bool, error) {
	f.mu.Lock()
	gate := f.readyGate
	f.mu.Unlock()
	if gate != nil {
		select {
		case <-gate:
		case <-ctx.Done():
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if err := ctx.Err(); err != nil {
		f.rec.add("tor cancelled ready")
		return false, err
	}
	f.rec.add("tor ready")
	return f.ready, f.readyErr
}

func (f *fakeTor) NewIdentity(ctx context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if err := ctx.Err(); err != nil {
		f.rec.add("tor cancelled newnym")
		return err
	}
	f.rec.add("tor newnym")
	return nil
}

func (f *fakeTor) Exits(ctx context.Context, isolation string) ([]torcontrol.Exit, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.isolations = append(f.isolations, isolation)
	if f.duringExits != nil {
		f.duringExits()
	}
	if err := ctx.Err(); err != nil {
		f.rec.add("tor cancelled exits")
		return nil, err
	}
	f.rec.add("tor exits")
	if f.exitsErr != nil {
		return nil, f.exitsErr
	}
	return slices.Clone(f.exits), nil
}

// setReady makes Ready answer ready and err.
func (f *fakeTor) setReady(ready bool, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ready, f.readyErr = ready, err
}

// setExits makes Exits answer exits, or err when it is not nil.
func (f *fakeTor) setExits(exits []torcontrol.Exit, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.exits, f.exitsErr = exits, err
}

// asked returns the nonces Exits was asked for, in order.
func (f *fakeTor) asked() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.isolations)
}

// callCount returns how many calls the service made.
func (f *fakeTor) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

// idleTor is a ready fake Tor for a service no worker runs.
func idleTor() *fakeTor {
	return &fakeTor{rec: &recorder{}, ready: true}
}

// fixture is a service over a fresh database, with a fake scanner of each
// bundled name and a fake scope and prober on each lane: scope and prober on
// the direct lane, whose jobs name proxy, and torScope and torProber on the
// Tor lane, whose jobs name torProxy.
type fixture struct {
	t         *testing.T
	db        *sql.DB
	store     *scan.Store
	sites     *site.Store
	findings  *finding.Store
	scanners  map[string]*fakeScanner
	scope     *fakeScope
	torScope  *fakeScope
	prober    *fakeProber
	torProber *fakeProber
	tor       *fakeTor
	rec       *recorder
	svc       *scan.Service
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	d := openDB(t)
	store := scan.NewStore(d)
	rec := &recorder{}
	f := &fixture{
		t: t, db: d, store: store, sites: site.NewStore(d, store), findings: finding.NewStore(d),
		scanners:  make(map[string]*fakeScanner, len(names)),
		scope:     newFakeScope("direct", rec),
		torScope:  newFakeScope("tor", rec),
		prober:    newFakeProber("direct", rec),
		torProber: newFakeProber("tor", rec),
		tor:       &fakeTor{rec: rec, ready: true},
		rec:       rec,
	}
	dirs := make(map[string]scan.Scanner, len(names))
	for _, n := range names {
		fake := &fakeScanner{name: n, rec: rec}
		f.scanners[n], dirs[n] = fake, fake
	}
	f.svc = f.newService(dirs)
	return f
}

// lanes are the fixture's two lanes.
func (f *fixture) lanes() map[scan.Route]scan.Lane {
	return map[scan.Route]scan.Lane{
		scan.RouteDirect: {Scope: f.scope, Probe: f.prober, Proxy: proxy},
		scan.RouteTor:    {Scope: f.torScope, Probe: f.torProber, Proxy: torProxy},
	}
}

// newService is a service on the fixture's stores and lanes with dirs.
func (f *fixture) newService(dirs map[string]scan.Scanner) *scan.Service {
	f.t.Helper()
	svc, err := scan.NewService(f.store, f.sites, f.findings, dirs, f.lanes(), f.tor, testConfig)
	if err != nil {
		f.t.Fatalf("NewService: %v", err)
	}
	return svc
}

// dir returns the fake scanner of name.
func (f *fixture) dir(name string) *fakeScanner {
	f.t.Helper()
	fake, ok := f.scanners[name]
	if !ok {
		f.t.Fatalf("no fake scanner %s", name)
	}
	return fake
}

// runWorker runs the worker until stop is called or the test ends.
func (f *fixture) runWorker() (stop func()) {
	ctx, cancel := context.WithCancel(f.t.Context())
	done := safego.Go(func() error { return f.svc.Run(ctx) })
	stop = sync.OnceFunc(func() {
		cancel()
		if err := <-done; err != nil {
			f.t.Errorf("Run: %v", err)
		}
	})
	f.t.Cleanup(stop)
	return stop
}

func (f *fixture) site(name string, urls ...string) site.Site {
	f.t.Helper()
	st, err := f.sites.Create(f.t.Context(), name, urls)
	if err != nil {
		f.t.Fatalf("create site %s: %v", name, err)
	}
	return st
}

// start starts a direct scan, then waits for the worker to act on it.
func (f *fixture) start(siteID int64, level job.Level, confirm bool, headers job.Headers) scan.Scan {
	f.t.Helper()
	return f.startOn(scan.RouteDirect, siteID, level, confirm, headers)
}

// startOn starts a scan on route, then waits for the worker to act on it.
func (f *fixture) startOn(route scan.Route, siteID int64, level job.Level, confirm bool, headers job.Headers) scan.Scan {
	f.t.Helper()
	sc, err := f.svc.Start(f.t.Context(), siteID, level, route, confirm, headers)
	if err != nil {
		f.t.Fatalf("Start: %v", err)
	}
	synctest.Wait()
	return sc
}

func (f *fixture) cancel(id int64) {
	f.t.Helper()
	if err := f.svc.Cancel(f.t.Context(), id); err != nil {
		f.t.Fatalf("Cancel(%d): %v", id, err)
	}
	synctest.Wait()
}

// advance moves the fake clock on by d, then waits for the worker to settle.
func (f *fixture) advance(d time.Duration) {
	time.Sleep(d)
	synctest.Wait()
}

// endAll ends every scanner's job in st.
func (f *fixture) endAll(st job.State, errText string) {
	f.t.Helper()
	for _, n := range names {
		f.dir(n).end(f.t, st, errText)
	}
}

func (f *fixture) get(id int64) scan.Scan {
	f.t.Helper()
	return get(f.t, f.store, id)
}

func (f *fixture) stored(id int64) []finding.Stored {
	f.t.Helper()
	stored, err := f.findings.ForScan(f.t.Context(), id)
	if err != nil {
		f.t.Fatalf("ForScan(%d): %v", id, err)
	}
	return stored
}

func wantStatus(t *testing.T, sc scan.Scan, st scan.Status) {
	t.Helper()
	if sc.Status != st {
		t.Fatalf("scan %d is %v (error %q), want %v", sc.ID, sc.Status, sc.Error, st)
	}
}

func wantRun(t *testing.T, sc scan.Scan, scanner string, st scan.RunState) scan.Run {
	t.Helper()
	r := runOf(t, sc, scanner)
	if r.State != st {
		t.Fatalf("scan %d's %s run is %v (error %q), want %v", sc.ID, scanner, r.State, r.Error, st)
	}
	return r
}

// fnd is a finding of scanner's rule on host, seen at url.
func fnd(scanner, rule, host, at string) finding.Finding {
	return finding.Finding{
		Scanner: scanner, RuleID: rule, Host: host, Title: rule, Severity: finding.Medium,
		Locations: []finding.Location{{URL: at}},
	}
}

func TestScanRunsEveryScannerAndStoresFindings(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		f.runWorker()
		st := f.site("Shop", "https://shop.example/", "https://api.example:8443/v1")
		begin := time.Now()
		sc := f.start(st.ID, job.Safe, false, nil)

		for _, n := range names {
			jobs := f.dir(n).submitted()
			if len(jobs) != 1 {
				t.Fatalf("%s got %d jobs, want 1", n, len(jobs))
			}
			lim := scan.LimitsFor(n, job.Safe, scan.RouteDirect)
			got := jobs[0]
			// Two start URLs, so twice the deadline of one, from submission.
			if want := begin.Add(2 * lim.Deadline); !got.Deadline.Equal(want) {
				t.Errorf("%s job's deadline = %v, want %v", n, got.Deadline, want)
			}
			got.Deadline = time.Time{}
			want := job.Job{
				ID: strconv.FormatInt(sc.ID, 10) + "-" + n, ScanID: sc.ID, Scanner: n, Level: job.Safe,
				URLs: st.URLs, Proxy: proxy, Rate: lim.Rate,
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("%s job = %+v, want %+v", n, got, want)
			}
		}
		wantScope := egress.Scope{
			ScanID: sc.ID, Hosts: []string{"api.example", "shop.example"}, Ports: []int{80, 443, 8443},
			Targets: []string{"api.example:8443", "shop.example:443"},
		}
		if got := f.scope.last(t); !reflect.DeepEqual(got, wantScope) {
			t.Errorf("scope = %+v, want %+v", got, wantScope)
		}
		running := f.get(sc.ID)
		wantStatus(t, running, scan.Running)
		for _, n := range names {
			wantRun(t, running, n, scan.RunRunning)
		}

		f.dir(zap.Name).report(t, "spidering")
		f.advance(poll)
		if r := wantRun(t, f.get(sc.ID), zap.Name, scan.RunRunning); r.Phase != "spidering" || r.Version != toolVersion {
			t.Fatalf("zap run = %+v, want its phase and version recorded", r)
		}

		f.dir(zap.Name).end(t, job.Completed, "",
			fnd(zap.Name, "10038", "shop.example", "https://shop.example/"),
			fnd(zap.Name, "10038", "shop.example", "https://shop.example/login"))
		f.dir(nuclei.Name).end(t, job.Completed, "", fnd(nuclei.Name, "git-config", "shop.example", "https://shop.example/.git/config"))
		f.dir(testssl.Name).end(t, job.Completed, "")
		f.advance(poll)

		done := f.get(sc.ID)
		wantStatus(t, done, scan.Completed)
		for _, n := range names {
			if r := wantRun(t, done, n, scan.RunCompleted); r.Version != toolVersion || r.Error != "" {
				t.Errorf("%s run = %+v, want the version and no error", n, r)
			}
		}
		stored := f.stored(sc.ID)
		if len(stored) != 2 {
			t.Fatalf("stored %d findings, want 2: %+v", len(stored), stored)
		}
		for i := range stored {
			if stored[i].Scanner == zap.Name && (stored[i].LocationCount != 2 || len(stored[i].Locations) != 2) {
				t.Errorf("zap's finding = %+v, want its two URLs collapsed into one finding", stored[i])
			}
		}
	})
}

// logBuffer collects the default logger's JSON lines while a test runs.
type logBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// records decodes each line logged so far.
func (l *logBuffer) records(t *testing.T) []map[string]any {
	t.Helper()
	var recs []map[string]any
	for line := range strings.Lines(l.String()) {
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("log line %q: %v", line, err)
		}
		recs = append(recs, rec)
	}
	return recs
}

// withMessage counts the records whose msg is msg.
func withMessage(recs []map[string]any, msg string) int {
	n := 0
	for _, rec := range recs {
		if rec["msg"] == msg {
			n++
		}
	}
	return n
}

func captureLogs(t *testing.T) *logBuffer {
	t.Helper()
	buf := &logBuffer{}
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return buf
}

// assertNotStored fails if a value of any row of any table in d holds secret.
func assertNotStored(t *testing.T, d *sql.DB, secret string) {
	t.Helper()
	tables := tableNames(t, d)
	values := 0
	for _, table := range tables {
		values += assertTableClean(t, d, table, secret)
	}
	if !slices.Contains(tables, "scans") || values == 0 {
		t.Fatalf("searched %d values in tables %v, want the scans table and its rows", values, tables)
	}
}

// tableNames returns the name of every table in d.
func tableNames(t *testing.T, d *sql.DB) []string {
	t.Helper()
	rows, err := d.QueryContext(t.Context(), `SELECT name FROM sqlite_master WHERE type = 'table'`)
	if err != nil {
		t.Fatalf("list tables: %v", err)
	}
	defer rows.Close()
	var tables []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatalf("list tables: %v", err)
		}
		tables = append(tables, name)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("list tables: %v", err)
	}
	return tables
}

// assertTableClean fails if a value in table holds secret, and returns how
// many values it read.
func assertTableClean(t *testing.T, d *sql.DB, table, secret string) int {
	t.Helper()
	rows, err := d.QueryContext(t.Context(), "SELECT * FROM "+strconv.Quote(table))
	if err != nil {
		t.Fatalf("read %s: %v", table, err)
	}
	defer rows.Close()
	cols, err := rows.Columns()
	if err != nil {
		t.Fatalf("read %s: %v", table, err)
	}
	vals := make([]any, len(cols))
	ptrs := make([]any, len(cols))
	for i := range vals {
		ptrs[i] = &vals[i]
	}
	n := 0
	for rows.Next() {
		if err := rows.Scan(ptrs...); err != nil {
			t.Fatalf("read %s: %v", table, err)
		}
		for i, v := range vals {
			text := fmt.Sprint(v)
			if b, ok := v.([]byte); ok {
				text = string(b)
			}
			if strings.Contains(text, secret) {
				t.Errorf("%s.%s holds the session", table, cols[i])
			}
			n++
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("read %s: %v", table, err)
	}
	return n
}

func TestSessionNeverStored(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		logs := captureLogs(t)
		f := newFixture(t)
		f.runWorker()
		const secret = "s3ss10n-Value-7f3a9c"
		session := job.Headers{{Name: "Cookie", Value: "sid=" + secret}, {Name: "Authorization", Value: "Bearer " + secret}}
		st := f.site("Shop", "https://shop.example/")
		sc := f.start(st.ID, job.Safe, false, session)
		if !sc.HasSession {
			t.Fatal("Start returned a scan without has_session")
		}
		for _, n := range names {
			jobs := f.dir(n).submitted()
			if len(jobs) != 1 || !reflect.DeepEqual(jobs[0].Headers, session) {
				t.Fatalf("%s did not get the session in its one job", n)
			}
		}
		if f.svc.HoldsSession(sc.ID) {
			t.Error("the service holds the session after the jobs were written")
		}

		f.endAll(job.Completed, "")
		f.advance(poll)
		done := f.get(sc.ID)
		wantStatus(t, done, scan.Completed)
		if !done.HasSession || count(t, f.db, `SELECT count(*) FROM scans WHERE id = ? AND has_session = 1`, sc.ID) != 1 {
			t.Error("has_session is not recorded")
		}
		assertNotStored(t, f.db, secret)

		if strings.Contains(logs.String(), secret) {
			t.Error("a log line holds the session")
		}
		recs := logs.records(t)
		for _, rec := range recs {
			if _, ok := rec["scan_id"]; !ok {
				t.Errorf("log line without scan_id: %v", rec)
			}
		}
		if len(recs) == 0 {
			t.Error("the service logged nothing")
		}
	})
}

func TestBadSessionRefused(t *testing.T) {
	f := newFixture(t)
	st := f.site("Shop", "https://shop.example/")
	const secret = "s3ss10n-Value-7f3a9c"
	cases := []struct {
		name    string
		session job.Headers
		names   string
	}{
		{"CR and LF in a value", job.Headers{{Name: "Cookie", Value: "sid=" + secret + "\r\nX-Admin: 1"}}, "header 1"},
		{"a bad name", job.Headers{{Name: "Cookie", Value: "sid=abcdef"}, {Name: "X Token", Value: secret}}, "header 2"},
	}
	for _, c := range cases {
		_, err := f.svc.Start(t.Context(), st.ID, job.Safe, scan.RouteDirect, false, c.session)
		if !errors.Is(err, scan.ErrInvalid) || !strings.Contains(err.Error(), c.names) || strings.Contains(err.Error(), secret) {
			t.Errorf("%s: Start = %v, want ErrInvalid naming %s and not the value", c.name, err, c.names)
		}
	}
	if scans, err := f.store.ListForSite(t.Context(), st.ID); err != nil || len(scans) != 0 {
		t.Fatalf("ListForSite = %d scans, %v, want none queued", len(scans), err)
	}
}

func TestSessionScanIsHTTPSOnly(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		f.runWorker()
		session := job.Headers{{Name: "Cookie", Value: "sid=abcdef"}}

		mixed := f.site("Mixed", "https://shop.example/", "http://blog.example/")
		_, err := f.svc.Start(t.Context(), mixed.ID, job.Safe, scan.RouteDirect, false, session)
		if !errors.Is(err, scan.ErrInvalid) || !strings.Contains(err.Error(), "http://blog.example/") {
			t.Fatalf("Start of a session scan on a site with an http URL = %v, want ErrInvalid naming the URL", err)
		}
		if scans, err := f.store.ListForSite(t.Context(), mixed.ID); err != nil || len(scans) != 0 {
			t.Fatalf("ListForSite = %d scans, %v, want none queued", len(scans), err)
		}

		// An https URL on port 80 still leaves 80 out (R5).
		secure := f.site("Secure", "https://shop.example/", "https://admin.example:8443/", "https://legacy.example:80/")
		sc := f.start(secure.ID, job.Safe, false, session)
		want := egress.Scope{
			ScanID: sc.ID, Hosts: []string{"admin.example", "legacy.example", "shop.example"},
			Ports: []int{443, 8443}, HTTPSOnly: true,
			Targets: []string{"admin.example:8443", "legacy.example:80", "shop.example:443"},
		}
		if got := f.scope.last(t); !reflect.DeepEqual(got, want) {
			t.Fatalf("scope = %+v, want %+v, HTTPS only and no port 80", got, want)
		}
	})
}

func TestAttackNeedsConfirmationAndAllowsOOB(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		f.runWorker()
		st := f.site("Shop", "https://shop.example/")

		cases := []struct {
			name    string
			level   job.Level
			confirm bool
		}{
			{"attack unconfirmed", job.Attack, false},
			{"no level", 0, true},
		}
		for _, c := range cases {
			_, err := f.svc.Start(t.Context(), st.ID, c.level, scan.RouteDirect, c.confirm, nil)
			if !errors.Is(err, scan.ErrInvalid) || err.Error() == scan.ErrInvalid.Error() {
				t.Errorf("%s: Start = %v, want ErrInvalid with a message of its own", c.name, err)
			}
		}
		synctest.Wait()
		if scans, err := f.store.ListForSite(t.Context(), st.ID); err != nil || len(scans) != 0 {
			t.Fatalf("ListForSite = %d scans, %v, want none queued", len(scans), err)
		}

		sc := f.start(st.ID, job.Attack, true, nil)
		want := egress.Scope{
			ScanID: sc.ID, Hosts: []string{"shop.example"}, Ports: []int{80, 443}, AllowOOB: true,
			Targets: []string{"shop.example:443"},
		}
		if got := f.scope.last(t); !reflect.DeepEqual(got, want) {
			t.Fatalf("scope = %+v, want %+v", got, want)
		}
		for _, n := range names {
			jobs := f.dir(n).submitted()
			if len(jobs) != 1 || jobs[0].Level != job.Attack || jobs[0].Rate != scan.LimitsFor(n, job.Attack, scan.RouteDirect).Rate {
				t.Errorf("%s jobs = %d, want one attack job", n, len(jobs))
			}
		}
	})
}

func TestTestRateReplacesEveryJobsRequestsPerSecond(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		cfg := testConfig
		cfg.TestRequestsPerSecond = 500
		dirs := make(map[string]scan.Scanner, len(names))
		for n, s := range f.scanners {
			dirs[n] = s
		}
		svc, err := scan.NewService(f.store, f.sites, f.findings, dirs, f.lanes(), f.tor, cfg)
		if err != nil {
			t.Fatalf("NewService: %v", err)
		}
		f.svc = svc
		f.runWorker()
		st := f.site("Shop", "https://shop.example/")
		f.start(st.ID, job.Safe, false, nil)
		f.endAll(job.Completed, "")
		f.advance(poll)
		// A Tor scan's rate is replaced too, so the test stack's Tor scan does
		// not wait on the rate meant for an exit.
		f.startOn(scan.RouteTor, st.ID, job.Safe, false, nil)
		for _, n := range names {
			jobs := f.dir(n).submitted()
			if len(jobs) != 2 {
				t.Fatalf("%s got %d jobs, want one of each route", n, len(jobs))
			}
			for i, route := range []scan.Route{scan.RouteDirect, scan.RouteTor} {
				want := job.Rate{RequestsPerSecond: 500, Concurrency: scan.LimitsFor(n, job.Safe, route).Rate.Concurrency}
				if jobs[i].Rate != want {
					t.Errorf("%s's %v job runs at %+v, want %+v", n, route, jobs[i].Rate, want)
				}
			}
		}
	})
}

func TestScopeLifecycle(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		f.runWorker()
		st := f.site("Shop", "https://shop.example/")

		completed := f.start(st.ID, job.Safe, false, nil)
		f.endAll(job.Completed, "")
		f.advance(poll)
		failed := f.start(st.ID, job.Safe, false, nil)
		f.endAll(job.Failed, "the tool exited with code 1")
		f.advance(poll)
		cancelled := f.start(st.ID, job.Safe, false, nil)
		f.cancel(cancelled.ID)
		f.endAll(job.Cancelled, "")
		f.advance(poll)

		wantStatus(t, f.get(completed.ID), scan.Completed)
		wantStatus(t, f.get(failed.ID), scan.Failed)
		wantStatus(t, f.get(cancelled.ID), scan.Cancelled)
		if f.scope.live() {
			t.Error("a scope is still published with no scan running")
		}
		// Each scan: the other lane's scope cleared and the scan's published,
		// then each directory cleared and its job written, and at the end the
		// refusals saved, every lane's scope cleared and every directory
		// cleared.
		want := make([]string, 0, 42)
		for _, id := range []int64{completed.ID, failed.ID, cancelled.ID} {
			n := strconv.FormatInt(id, 10)
			want = append(want, "clear tor scope", "publish direct "+n)
			for _, name := range names {
				want = append(want, "clear "+name, "submit "+n+"-"+name)
			}
			want = append(want, "refusals direct "+n, "clear direct scope", "clear tor scope")
			for _, name := range names {
				want = append(want, "clear "+name)
			}
		}
		if got := f.rec.matching("publish", "submit", "clear", "refusals"); !reflect.DeepEqual(got, want) {
			t.Fatalf("steps =\n%v\nwant\n%v", got, want)
		}
	})
}

func TestCancelRunningScan(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		f.runWorker()
		st := f.site("Shop", "https://shop.example/")
		sc := f.start(st.ID, job.Safe, false, nil)
		f.dir(testssl.Name).end(t, job.Completed, "", fnd(testssl.Name, "BREACH", "shop.example", "https://shop.example/"))
		f.dir(zap.Name).report(t, "active scan 40%")
		f.advance(poll)

		f.cancel(sc.ID)
		for _, n := range []string{zap.Name, nuclei.Name} {
			if got := f.dir(n).cancelled(); got != 1 {
				t.Errorf("%s got %d cancels, want 1", n, got)
			}
		}
		if got := f.dir(testssl.Name).cancelled(); got != 0 {
			t.Errorf("testssl, which had ended, got %d cancels", got)
		}
		wantStatus(t, f.get(sc.ID), scan.Running)

		partial := fnd(zap.Name, "40012", "shop.example", "https://shop.example/search")
		partial.Partial = true
		f.dir(zap.Name).end(t, job.Cancelled, "", partial)
		f.dir(nuclei.Name).end(t, job.Cancelled, "")
		f.advance(poll)

		done := f.get(sc.ID)
		wantStatus(t, done, scan.Cancelled)
		wantRun(t, done, zap.Name, scan.RunCancelled)
		wantRun(t, done, nuclei.Name, scan.RunCancelled)
		wantRun(t, done, testssl.Name, scan.RunCompleted)
		stored := f.stored(sc.ID)
		if len(stored) != 2 {
			t.Fatalf("stored %d findings, want testssl's and zap's partial one", len(stored))
		}
		for i := range stored {
			if stored[i].Scanner == zap.Name && !stored[i].Partial {
				t.Errorf("zap's finding = %+v, want it partial", stored[i])
			}
		}
		if err := f.svc.Cancel(t.Context(), sc.ID); !errors.Is(err, scan.ErrConflict) {
			t.Fatalf("Cancel of an ended scan = %v, want ErrConflict", err)
		}
	})
}

func TestCancelQueuedScan(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		f.runWorker()
		first := f.start(f.site("A", "https://a.example/").ID, job.Safe, false, nil)
		queued := f.start(f.site("B", "https://b.example/").ID, job.Safe, false, job.Headers{{Name: "Cookie", Value: "sid=abcdef"}})
		wantStatus(t, f.get(queued.ID), scan.Queued)
		if !f.svc.HoldsSession(queued.ID) {
			t.Fatal("the service does not hold the queued scan's session")
		}

		f.cancel(queued.ID)
		got := f.get(queued.ID)
		wantStatus(t, got, scan.Cancelled)
		for _, n := range names {
			wantRun(t, got, n, scan.RunCancelled)
			if c := f.dir(n).cancelled(); c != 0 {
				t.Errorf("%s got %d cancels, but its job belongs to the running scan", n, c)
			}
		}
		if f.svc.HoldsSession(queued.ID) {
			t.Error("the service holds the cancelled scan's session")
		}
		wantStatus(t, f.get(first.ID), scan.Running)

		f.endAll(job.Completed, "")
		f.advance(poll)
		wantStatus(t, f.get(first.ID), scan.Completed)
		wantStatus(t, f.get(queued.ID), scan.Cancelled)
		for _, n := range names {
			jobs := f.dir(n).submitted()
			for i := range jobs {
				if jobs[i].ScanID == queued.ID {
					t.Errorf("%s got a job of the cancelled scan", n)
				}
			}
		}
		if err := f.svc.Cancel(t.Context(), queued.ID+100); !errors.Is(err, scan.ErrNotFound) {
			t.Fatalf("Cancel of a missing scan = %v, want ErrNotFound", err)
		}
	})
}

// TestSpan pins how a run's details write the worker's grace and stall
// timeout: minutes when whole, seconds otherwise, never Go's 4m0s.
func TestSpan(t *testing.T) {
	for d, want := range map[time.Duration]string{
		4 * time.Minute:         "4 min",
		time.Hour:               "60 min",
		90 * time.Second:        "90 s",
		1500 * time.Millisecond: "2 s",
	} {
		if got := scan.Span(d); got != want {
			t.Errorf("Span(%v) = %q, want %q", d, got, want)
		}
	}
}

func TestStalledScannerFails(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		f.runWorker()
		sc := f.start(f.site("Shop", "https://shop.example/").ID, job.Safe, false, nil)
		f.dir(zap.Name).report(t, "spidering")
		f.dir(testssl.Name).end(t, job.Completed, "")
		// Another job's final status and findings are not this job's (R14).
		f.dir(nuclei.Name).writeStale("0-"+nuclei.Name, fnd(nuclei.Name, "stale", "shop.example", "https://shop.example/"))

		// The worker reads zap's status at the first poll. nuclei never
		// writes one of its own, so its clock runs from the job's submission.
		f.advance(stall - poll)
		for _, n := range []string{zap.Name, nuclei.Name} {
			if c := f.dir(n).cancelled(); c != 0 {
				t.Fatalf("%s stopped after %v, before the stall timeout", n, stall-poll)
			}
		}
		f.advance(poll)
		if c := f.dir(nuclei.Name).cancelled(); c != 1 {
			t.Fatalf("nuclei got %d cancels %v after its job without a status, want 1", c, stall)
		}
		if r := wantRun(t, f.get(sc.ID), nuclei.Name, scan.RunFailed); r.Error != "stopped after 4 min without progress" {
			t.Errorf("nuclei run error = %q, want the stall named in minutes", r.Error)
		}
		if c := f.dir(zap.Name).cancelled(); c != 0 {
			t.Fatal("zap stopped before its own status went unchanged for the stall timeout")
		}
		f.advance(poll)
		if c := f.dir(zap.Name).cancelled(); c != 1 {
			t.Fatalf("zap got %d cancels, want 1", c)
		}
		done := f.get(sc.ID)
		wantStatus(t, done, scan.Completed)
		if r := wantRun(t, done, zap.Name, scan.RunFailed); r.Phase != "spidering" || r.Version != toolVersion {
			t.Errorf("zap run = %+v, want its last phase and version kept", r)
		}
		if stored := f.stored(sc.ID); len(stored) != 0 {
			t.Errorf("stored %+v, want nothing from another job's findings", stored)
		}
	})
}

func TestDeadlineTimesOut(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		f.runWorker()
		sc := f.start(f.site("Shop", "https://shop.example/").ID, job.Safe, false, nil)
		f.dir(zap.Name).end(t, job.Completed, "")
		// nuclei's runner stopped it at its deadline, as runners do.
		partial := fnd(nuclei.Name, "tech-detect", "shop.example", "https://shop.example/")
		partial.Partial = true
		f.dir(nuclei.Name).end(t, job.TimedOut, "", partial)

		// testssl keeps reporting, so it never stalls, but never ends.
		tls := f.dir(testssl.Name)
		cutoff := tls.submitted()[0].Deadline.Add(grace)
		for time.Until(cutoff) > time.Minute {
			tls.report(t, "testing protocols")
			f.advance(time.Minute)
		}
		tls.report(t, "testing ciphers")
		f.advance(time.Until(cutoff) - poll)
		if c := tls.cancelled(); c != 0 {
			t.Fatalf("testssl stopped before its grace past the deadline ran out")
		}
		wantRun(t, f.get(sc.ID), testssl.Name, scan.RunRunning)
		f.advance(poll)
		if c := tls.cancelled(); c != 1 {
			t.Fatalf("testssl got %d cancels at the end of its grace, want 1", c)
		}

		done := f.get(sc.ID)
		wantStatus(t, done, scan.Completed)
		if r := wantRun(t, done, testssl.Name, scan.RunTimedOut); r.Error != "stopped 4 min past its deadline" ||
			r.Phase != "testing ciphers" || r.Version != toolVersion {
			t.Errorf("testssl run = %+v, want the grace in minutes, its last phase and its version", r)
		}
		wantRun(t, done, nuclei.Name, scan.RunTimedOut)
		stored := f.stored(sc.ID)
		if len(stored) != 1 || stored[0].Scanner != nuclei.Name || !stored[0].Partial {
			t.Fatalf("stored %+v, want nuclei's partial finding", stored)
		}
	})
}

func TestAllScannersFailedFailsScan(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		f.runWorker()
		sc := f.start(f.site("Shop", "https://shop.example/").ID, job.Safe, false, nil)
		f.dir(zap.Name).report(t, "spidering")
		f.advance(poll)
		// zap's runner restarts, and settles the job without a version.
		f.dir(zap.Name).restarted(t)
		f.dir(nuclei.Name).end(t, job.Failed, "the tool exited with code 2")
		f.dir(testssl.Name).end(t, job.Failed, "the tool exited with code 2")
		f.advance(poll)

		done := f.get(sc.ID)
		wantStatus(t, done, scan.Failed)
		if done.Error == "" {
			t.Error("the failed scan has no error")
		}
		for _, n := range []string{nuclei.Name, testssl.Name} {
			if r := wantRun(t, done, n, scan.RunFailed); r.Error != "the tool exited with code 2" || r.Version != toolVersion {
				t.Errorf("%s run = %+v, want the scanner's own error and version", n, r)
			}
		}
		if r := wantRun(t, done, zap.Name, scan.RunFailed); r.Error != "runner restarted" || r.Version != toolVersion {
			t.Errorf("zap run = %+v, want the runner's error and the version it reported before", r)
		}
	})
}

func TestOneScannerFailedStillCompletes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		f.runWorker()
		sc := f.start(f.site("Shop", "https://shop.example/").ID, job.Safe, false, nil)
		f.dir(zap.Name).end(t, job.Failed, "the tool exited with code 2", fnd(zap.Name, "10038", "shop.example", "https://shop.example/"))
		f.dir(nuclei.Name).end(t, job.Completed, "")
		f.dir(testssl.Name).end(t, job.Completed, "")
		f.advance(poll)

		done := f.get(sc.ID)
		wantStatus(t, done, scan.Completed)
		if r := wantRun(t, done, zap.Name, scan.RunFailed); r.Error != "the tool exited with code 2" {
			t.Errorf("zap run error = %q, want the scanner's own", r.Error)
		}
		if stored := f.stored(sc.ID); len(stored) != 1 || stored[0].Scanner != zap.Name {
			t.Fatalf("stored %+v, want the failed run's finding kept", stored)
		}
	})
}

func TestScannerWithoutLimitsFails(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		logs := captureLogs(t)
		f := newFixture(t)
		// A scanner LimitsFor has no row for gets no job.
		odd := &fakeScanner{name: "odd", rec: f.rec}
		dirs := map[string]scan.Scanner{zap.Name: f.dir(zap.Name), odd.name: odd}
		f.svc = f.newService(dirs)
		f.runWorker()
		sc := f.start(f.site("Shop", "https://shop.example/").ID, job.Safe, false, nil)

		if jobs := odd.submitted(); len(jobs) != 0 {
			t.Fatalf("a scanner without limits got %d jobs, want none", len(jobs))
		}
		if r := wantRun(t, f.get(sc.ID), odd.name, scan.RunFailed); !strings.Contains(r.Error, "no deadline or rate") {
			t.Errorf("its run error = %q, want the missing limits named", r.Error)
		}
		recs := logs.records(t)
		if withMessage(recs, "cannot hand the scanner its job") != 1 {
			t.Errorf("logged %v, want the refused job logged once", recs)
		}
		for _, rec := range recs {
			if v, ok := rec["error"]; ok && v == nil {
				t.Errorf("log line with a nil error: %v", rec)
			}
		}
		f.dir(zap.Name).end(t, job.Completed, "")
		f.advance(poll)
		wantStatus(t, f.get(sc.ID), scan.Completed)
	})
}

func TestOneScanAtATime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		f.runWorker()
		first := f.start(f.site("A", "https://a.example/").ID, job.Safe, false, nil)
		second := f.start(f.site("B", "https://b.example/").ID, job.Safe, false, nil)
		wantStatus(t, f.get(second.ID), scan.Queued)
		for _, n := range names {
			if jobs := f.dir(n).submitted(); len(jobs) != 1 || jobs[0].ScanID != first.ID {
				t.Fatalf("%s got %d jobs while the first scan ran, want only the first scan's", n, len(jobs))
			}
		}

		f.endAll(job.Completed, "")
		f.advance(poll)
		wantStatus(t, f.get(first.ID), scan.Completed)
		wantStatus(t, f.get(second.ID), scan.Running)
		for _, n := range names {
			if jobs := f.dir(n).submitted(); len(jobs) != 2 || jobs[1].ScanID != second.ID {
				t.Fatalf("%s got %d jobs, want the second scan's after the first's", n, len(jobs))
			}
		}
		f.endAll(job.Completed, "")
		f.advance(poll)
		wantStatus(t, f.get(second.ID), scan.Completed)
	})
}

func TestRefusalsStoredAtEnd(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		f.runWorker()
		sc := f.start(f.site("Shop", "https://shop.example/").ID, job.Safe, false, nil)
		cdn := egress.Refusal{ScanID: sc.ID, Host: "cdn.example", Port: 443, Reason: egress.ReasonOutOfScope}
		port := egress.Refusal{ScanID: sc.ID, Host: "shop.example", Port: 8080, Reason: egress.ReasonPort}
		f.scope.refuse(port, cdn, cdn)
		f.endAll(job.Completed, "")
		f.advance(poll)

		got, err := f.store.Refusals(t.Context(), sc.ID)
		want := []scan.Refused{
			{Host: "cdn.example", Port: 443, Reason: egress.ReasonOutOfScope},
			{Host: "shop.example", Port: 8080, Reason: egress.ReasonPort},
		}
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("Refusals = %+v, %v, want %+v", got, err, want)
		}
		n := strconv.FormatInt(sc.ID, 10)
		if steps := f.rec.matching("refusals", "clear direct scope"); !reflect.DeepEqual(steps, []string{"refusals direct " + n, "clear direct scope"}) {
			t.Fatalf("steps = %v, want the refusals read before the scope is cleared", steps)
		}
	})
}

// A restart in the middle of a Tor scan leaves its scope on the Tor lane, and
// maybe one on the direct lane that a crash kept from being cleared. Recover
// clears both before the server answers, so the next scan of either route
// meets no scope left over.
func TestRecoverClearsBothScopes(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	st := f.site("Shop", "https://shop.example/")
	running, err := f.store.Enqueue(ctx, st.ID, job.Safe, scan.RouteTor, false, st.URLs, st.Hosts, names)
	if err != nil {
		t.Fatalf("Enqueue: %v", err)
	}
	markRunning(t, f.store, running.ID)
	queued, err := f.store.Enqueue(ctx, st.ID, job.Safe, scan.RouteDirect, false, st.URLs, st.Hosts, names)
	if err != nil {
		t.Fatalf("Enqueue: %v", err)
	}
	session, err := f.svc.Start(ctx, st.ID, job.Safe, scan.RouteDirect, false, job.Headers{{Name: "Cookie", Value: "sid=abcdef"}})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if !f.svc.HoldsSession(session.ID) {
		t.Fatal("the service does not hold the queued scan's session")
	}
	if err := f.torScope.Publish(egress.Scope{ScanID: running.ID, Isolation: strings.Repeat("ab", 16)}); err != nil {
		t.Fatal(err)
	}
	if err := f.scope.Publish(egress.Scope{ScanID: running.ID - 1}); err != nil {
		t.Fatal(err)
	}

	if err := f.svc.Recover(ctx); err != nil {
		t.Fatalf("Recover: %v", err)
	}
	if got := f.get(running.ID); got.Status != scan.Failed || got.Error != "Outrider restarted mid-scan" {
		t.Errorf("running scan = %v %q, want failed by the restart", got.Status, got.Error)
	}
	if got := f.get(session.ID); got.Status != scan.Failed || !strings.Contains(got.Error, "session") {
		t.Errorf("queued session scan = %v %q, want failed for its lost session", got.Status, got.Error)
	}
	wantStatus(t, f.get(queued.ID), scan.Queued)
	if f.svc.HoldsSession(session.ID) {
		t.Error("the service still holds the session of a scan Recover failed")
	}
	for _, n := range names {
		if c := f.dir(n).cleared(); c != 1 {
			t.Errorf("%s directory cleared %d times, want 1", n, c)
		}
	}
	if f.scope.live() || f.torScope.live() {
		t.Errorf("a scope is still published: direct %v, tor %v", f.scope.live(), f.torScope.live())
	}
}

// A scanner shares its uid with the server, so it can leave an entry in its
// job directory the server cannot remove, or keep writing into one while the
// server empties it. Recover logs a directory it cannot clear and goes on,
// since a server that exits would restart into the same failure, and the
// scanner's next run fails when its directory cannot be cleared. A scope
// Recover cannot clear still fails it, since egress would keep admitting the
// interrupted scan's hosts.
func TestRecoverGoesOnPastAJobDirectoryItCannotClear(t *testing.T) {
	logs := captureLogs(t)
	f := newFixture(t)
	f.dir(zap.Name).failClear(errors.New("RemoveAll work/locked: permission denied"))
	if err := f.scope.Publish(egress.Scope{ScanID: 1}); err != nil {
		t.Fatal(err)
	}

	if err := f.svc.Recover(t.Context()); err != nil {
		t.Fatalf("Recover: %v", err)
	}
	if f.scope.live() {
		t.Error("the scope is still published")
	}
	for _, n := range []string{nuclei.Name, testssl.Name} {
		if c := f.dir(n).cleared(); c != 1 {
			t.Errorf("%s directory cleared %d times, want 1", n, c)
		}
	}
	logged := false
	for _, rec := range logs.records(t) {
		logged = logged || rec["msg"] == "cannot clear a job directory, its scanner's runs fail until it clears" &&
			rec["level"] == "ERROR" && rec["scanner"] == zap.Name
	}
	if !logged {
		t.Error("Recover did not log the job directory it could not clear")
	}

	f.scope.failClear(errors.New("read-only file system"))
	if err := f.svc.Recover(t.Context()); err == nil {
		t.Fatal("Recover passed without clearing the direct scope")
	}

	// A Tor scope it cannot clear fails it too, and the direct one is still
	// cleared.
	f.scope.failClear(nil)
	f.torScope.failClear(errors.New("read-only file system"))
	if err := f.scope.Publish(egress.Scope{ScanID: 1}); err != nil {
		t.Fatal(err)
	}
	if err := f.svc.Recover(t.Context()); err == nil {
		t.Fatal("Recover passed without clearing the Tor scope")
	}
	if f.scope.live() {
		t.Error("the direct scope is still published after the Tor one failed to clear")
	}
}

func TestQueuedSessionScanWithoutItsSessionFails(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		st := f.site("Shop", "https://shop.example/")
		// Queued with a session by a process whose memory is gone.
		lost, err := f.store.Enqueue(t.Context(), st.ID, job.Safe, scan.RouteDirect, true, st.URLs, st.Hosts, names)
		if err != nil {
			t.Fatalf("Enqueue: %v", err)
		}
		f.runWorker()
		synctest.Wait()

		if got := f.get(lost.ID); got.Status != scan.Failed || !strings.Contains(got.Error, "session") {
			t.Fatalf("scan = %v %q, want failed for its lost session", got.Status, got.Error)
		}
		for _, n := range names {
			if jobs := f.dir(n).submitted(); len(jobs) != 0 {
				t.Errorf("%s got a job of a scan without its session", n)
			}
		}
		if steps := f.rec.matching("publish"); len(steps) != 0 {
			t.Errorf("published a scope for a scan without its session: %v", steps)
		}
	})
}

func TestVanishedScanIsDropped(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		f.runWorker()
		gone := f.site("Gone", "https://gone.example/")
		vanished := f.start(gone.ID, job.Safe, false, nil)
		next := f.start(f.site("Kept", "https://kept.example/").ID, job.Safe, false, nil)
		// Deleted with its site, in the gap site.Store.Delete leaves (R36).
		exec(t, f.db, `DELETE FROM sites WHERE id = ?`, gone.ID)
		f.dir(zap.Name).end(t, job.Completed, "", fnd(zap.Name, "10038", "gone.example", "https://gone.example/"))
		f.advance(poll)

		if _, err := f.store.Get(t.Context(), vanished.ID); !errors.Is(err, scan.ErrNotFound) {
			t.Fatalf("Get of the vanished scan = %v, want ErrNotFound", err)
		}
		wantStatus(t, f.get(next.ID), scan.Running)
		dirs := make([]string, 0, len(names))
		for _, name := range names {
			dirs = append(dirs, "clear "+name)
		}
		// Its directories cleared for its jobs, then every scope and its
		// directories cleared, then the next scan's scope and directories.
		want := slices.Concat([]string{"clear tor scope", "publish direct " + strconv.FormatInt(vanished.ID, 10)}, dirs,
			[]string{"clear direct scope", "clear tor scope"}, dirs,
			[]string{"clear tor scope", "publish direct " + strconv.FormatInt(next.ID, 10)}, dirs)
		if got := f.rec.matching("publish", "clear"); !reflect.DeepEqual(got, want) {
			t.Fatalf("steps =\n%v\nwant\n%v", got, want)
		}
	})
}

func TestShutdownAbandonsTheRunningScan(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		stop := f.runWorker()
		sc := f.start(f.site("Shop", "https://shop.example/").ID, job.Safe, false, nil)
		stop()

		if f.scope.live() {
			t.Error("the scope is still published after the worker stopped")
		}
		for _, n := range names {
			if c := f.dir(n).cleared(); c != 2 {
				t.Errorf("%s directory cleared %d times, want before its job and at the stop", n, c)
			}
		}
		// The store keeps it running, for Recover to fail at the next start.
		wantStatus(t, f.get(sc.ID), scan.Running)
	})
}

func TestNewServiceRefusesNonPositiveDurations(t *testing.T) {
	cases := []struct {
		name  string
		cfg   scan.Config
		names []string
	}{
		{"zero poll", scan.Config{Stall: stall, Grace: grace}, []string{"Poll"}},
		{"negative stall", scan.Config{Poll: poll, Stall: -stall, Grace: grace}, []string{"Stall"}},
		{"zero grace", scan.Config{Poll: poll, Stall: stall}, []string{"Grace"}},
		{"none set", scan.Config{}, []string{"Poll", "Stall", "Grace"}},
		{"test rate above 1000", scan.Config{Poll: poll, Stall: stall, Grace: grace, TestRequestsPerSecond: 1001}, []string{"TestRequestsPerSecond"}},
		{"negative test rate", scan.Config{Poll: poll, Stall: stall, Grace: grace, TestRequestsPerSecond: -1}, []string{"TestRequestsPerSecond"}},
		{"zero probe wait", scan.Config{Poll: poll, Stall: stall, Grace: grace, ExitSample: exitSample}, []string{"ProbeWait"}},
	}
	for _, c := range cases {
		svc, err := scan.NewService(nil, nil, nil, nil, someLanes(), idleTor(), c.cfg)
		if err == nil || svc != nil {
			t.Errorf("%s: NewService = %v, %v, want an error and no service", c.name, svc, err)
			continue
		}
		for _, n := range c.names {
			if !strings.Contains(err.Error(), n) {
				t.Errorf("%s: error %q does not name %s", c.name, err, n)
			}
		}
	}
	if _, err := scan.NewService(nil, nil, nil, nil, someLanes(), idleTor(), testConfig); err != nil {
		t.Fatalf("NewService of a valid config: %v", err)
	}
}

func TestCancelledRunKeepsFindingsCollectedSlowly(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		f.runWorker()
		sc := f.start(f.site("Shop", "https://shop.example/").ID, job.Safe, false, nil)
		f.dir(nuclei.Name).end(t, job.Completed, "")
		f.dir(testssl.Name).end(t, job.Completed, "")
		z := f.dir(zap.Name)
		z.report(t, "active scan 40%")
		f.advance(poll)

		// zap's runner stops the tool and reads its findings, writing nothing
		// for as long as a runner may.
		f.cancel(sc.ID)
		f.advance(runnerSilence)
		if c := z.cancelled(); c != 1 {
			t.Fatalf("zap got %d cancels, want only the owner's: the worker stopped a runner still collecting", c)
		}
		partial := fnd(zap.Name, "40012", "shop.example", "https://shop.example/search")
		partial.Partial = true
		z.end(t, job.Cancelled, "", partial)
		f.advance(poll)

		done := f.get(sc.ID)
		wantStatus(t, done, scan.Cancelled)
		if r := wantRun(t, done, zap.Name, scan.RunCancelled); r.Error != "" {
			t.Errorf("zap run error = %q, want none of the worker's", r.Error)
		}
		if stored := f.stored(sc.ID); len(stored) != 1 || stored[0].Scanner != zap.Name || !stored[0].Partial {
			t.Fatalf("stored %+v, want zap's partial finding", stored)
		}
	})
}

func TestTimedOutRunKeepsFindingsReportedWithinGrace(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		f.runWorker()
		sc := f.start(f.site("Shop", "https://shop.example/").ID, job.Safe, false, nil)
		f.dir(nuclei.Name).end(t, job.Completed, "")
		f.dir(zap.Name).end(t, job.Completed, "")
		tls := f.dir(testssl.Name)
		deadline := tls.submitted()[0].Deadline
		for time.Until(deadline) > 0 {
			tls.report(t, "testing protocols")
			f.advance(time.Minute)
		}

		// At its deadline the runner stops the tool. It heartbeats through
		// SIGTERM's grace, then drains the output and reads the findings
		// writing nothing, and reports timed out, all as late as it may.
		tls.report(t, "testing protocols")
		f.advance(30 * time.Second)
		tls.report(t, "testing protocols")
		f.advance(runnerSilence - 30*time.Second)
		partial := fnd(testssl.Name, "BREACH", "shop.example", "https://shop.example/")
		partial.Partial = true
		tls.end(t, job.TimedOut, "", partial)
		f.advance(poll)

		if c := tls.cancelled(); c != 0 {
			t.Fatalf("testssl got %d cancels, want none: the worker stopped a runner still within its grace", c)
		}
		done := f.get(sc.ID)
		wantStatus(t, done, scan.Completed)
		if r := wantRun(t, done, testssl.Name, scan.RunTimedOut); r.Error != "" {
			t.Errorf("testssl run error = %q, want none of the worker's", r.Error)
		}
		if stored := f.stored(sc.ID); len(stored) != 1 || stored[0].Scanner != testssl.Name || !stored[0].Partial {
			t.Fatalf("stored %+v, want testssl's partial finding", stored)
		}
	})
}

func TestStatusReadErrorLoggedOncePerChange(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		logs := captureLogs(t)
		f := newFixture(t)
		f.runWorker()
		sc := f.start(f.site("Shop", "https://shop.example/").ID, job.Safe, false, nil)
		z := f.dir(zap.Name)
		z.failStatus(errors.New("decode status.json: unexpected end of JSON input"))
		f.advance(3 * poll)
		notRegular := errors.New("status.json is not a regular file")
		z.failStatus(notRegular)
		f.advance(3 * poll)
		z.failStatus(nil)
		z.report(t, "spidering")
		f.advance(poll)
		// After a read that works, the error before it is news again.
		z.failStatus(notRegular)
		f.advance(2 * poll)
		z.failStatus(nil)
		z.report(t, "passive scan")
		f.advance(poll)

		if n := withMessage(logs.records(t), "cannot read the scanner's status"); n != 3 {
			t.Fatalf("logged %d warnings over eight failed reads in three spells, want one per spell", n)
		}
		wantRun(t, f.get(sc.ID), zap.Name, scan.RunRunning)
	})
}

// Egress lets the scanners reach the scan's hosts alone and writes no page of
// its own, so a finding on any other host is one a scanner made of a host it
// never reached. It is dropped before it is stored, with a warning that
// counts it. A host spelled otherwise, as a scanner may echo it, is the
// scan's own.
func TestFindingsOnOtherHostsAreDropped(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		logs := captureLogs(t)
		f := newFixture(t)
		f.runWorker()
		sc := f.start(f.site("Shop", "https://shop.example/", "https://[2001:db8::1]/").ID, job.Safe, false, nil)
		f.dir(zap.Name).end(t, job.Completed, "",
			fnd(zap.Name, "10038", "shop.example", "https://shop.example/"),
			fnd(zap.Name, "10038", "cdn.example", "http://cdn.example/"),
			fnd(zap.Name, "10020", "SHOP.example.", "https://SHOP.example./x"))
		f.dir(nuclei.Name).end(t, job.Completed, "",
			fnd(nuclei.Name, "missing-headers", "elsewhere.example", "http://elsewhere.example/"),
			fnd(nuclei.Name, "git-config", "2001:db8::1", "https://[2001:db8::1]/.git/config"))
		f.dir(testssl.Name).end(t, job.Completed, "")
		f.advance(poll)

		wantStatus(t, f.get(sc.ID), scan.Completed)
		stored := f.stored(sc.ID)
		kept := make([]string, 0, len(stored))
		for _, st := range stored {
			kept = append(kept, st.Scanner+" "+st.RuleID+" "+st.Host)
		}
		slices.Sort(kept)
		want := []string{"nuclei git-config 2001:db8::1", "zap 10020 shop.example", "zap 10038 shop.example"}
		if !slices.Equal(kept, want) {
			t.Fatalf("stored %v, want %v", kept, want)
		}
		dropped := map[string]float64{}
		for _, rec := range logs.records(t) {
			if rec["msg"] == "dropped findings on hosts outside the scan" {
				if rec["level"] != "WARN" || rec["scan_id"] != float64(sc.ID) {
					t.Errorf("the drop is logged as %v, want a warning with the scan id", rec)
				}
				scanner, _ := rec["scanner"].(string)
				n, _ := rec["dropped"].(float64)
				dropped[scanner] = n
			}
		}
		if want := map[string]float64{zap.Name: 1, nuclei.Name: 1}; !reflect.DeepEqual(dropped, want) {
			t.Fatalf("drops logged %v, want %v", dropped, want)
		}
	})
}

func TestCancelBetweenPickupAndStartWritesNoJob(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		ctx := t.Context()
		st := f.site("Shop", "https://shop.example/")
		sc, err := f.svc.Start(ctx, st.ID, job.Safe, scan.RouteDirect, false, job.Headers{{Name: "Cookie", Value: "sid=abcdef"}})
		if err != nil {
			t.Fatalf("Start: %v", err)
		}
		// The worker has settled the cancels and picked the scan when the
		// owner's cancel arrives.
		picked, ok, err := f.store.NextQueued(ctx)
		if err != nil || !ok || picked.ID != sc.ID {
			t.Fatalf("NextQueued = %d, %v, %v, want scan %d", picked.ID, ok, err, sc.ID)
		}
		if err := f.svc.Cancel(ctx, sc.ID); err != nil {
			t.Fatalf("Cancel: %v", err)
		}
		f.svc.RunPicked(ctx, picked)

		got := f.get(sc.ID)
		wantStatus(t, got, scan.Cancelled)
		for _, n := range names {
			wantRun(t, got, n, scan.RunCancelled)
			if jobs := f.dir(n).submitted(); len(jobs) != 0 {
				t.Errorf("%s got a job of a scan cancelled before it started", n)
			}
		}
		if steps := f.rec.matching("publish"); len(steps) != 0 {
			t.Errorf("published a scope for a scan cancelled before it started: %v", steps)
		}
		if f.svc.HoldsSession(sc.ID) {
			t.Error("the service holds the session of a cancelled scan")
		}
	})
}

// someLanes are both lanes with fresh fake scopes, for a service no worker
// runs.
func someLanes() map[scan.Route]scan.Lane {
	rec := &recorder{}
	return map[scan.Route]scan.Lane{
		scan.RouteDirect: {Scope: newFakeScope("direct", rec), Probe: newFakeProber("direct", rec), Proxy: proxy},
		scan.RouteTor:    {Scope: newFakeScope("tor", rec), Probe: newFakeProber("tor", rec), Proxy: torProxy},
	}
}

// Every route has its lane, with a scope and a proxy of its own, so no scan
// can find its route without an egress, or borrow another route's.
func TestNewServiceRefusesALaneMissingOrIncomplete(t *testing.T) {
	cases := []struct {
		name string
		edit func(map[scan.Route]scan.Lane)
		want string
	}{
		{"no Tor lane", func(l map[scan.Route]scan.Lane) { delete(l, scan.RouteTor) }, "tor"},
		{"no direct lane", func(l map[scan.Route]scan.Lane) { delete(l, scan.RouteDirect) }, "direct"},
		{"no lanes", func(l map[scan.Route]scan.Lane) { clear(l) }, "direct"},
		{"a Tor lane without a proxy", func(l map[scan.Route]scan.Lane) {
			l[scan.RouteTor] = scan.Lane{Scope: l[scan.RouteTor].Scope, Probe: l[scan.RouteTor].Probe}
		}, "tor"},
		{"a direct lane without a scope", func(l map[scan.Route]scan.Lane) {
			l[scan.RouteDirect] = scan.Lane{Probe: l[scan.RouteDirect].Probe, Proxy: proxy}
		}, "direct"},
		{"a Tor lane without a prober", func(l map[scan.Route]scan.Lane) {
			l[scan.RouteTor] = scan.Lane{Scope: l[scan.RouteTor].Scope, Proxy: torProxy}
		}, "tor lane has no prober"},
		{"a direct lane without a prober", func(l map[scan.Route]scan.Lane) {
			l[scan.RouteDirect] = scan.Lane{Scope: l[scan.RouteDirect].Scope, Proxy: proxy}
		}, "direct lane has no prober"},
		{"two lanes with one proxy", func(l map[scan.Route]scan.Lane) {
			l[scan.RouteTor] = scan.Lane{Scope: l[scan.RouteTor].Scope, Proxy: proxy}
		}, "share the proxy " + proxy},
	}
	for _, c := range cases {
		lanes := someLanes()
		c.edit(lanes)
		svc, err := scan.NewService(nil, nil, nil, nil, lanes, idleTor(), testConfig)
		if err == nil || svc != nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: NewService = %v, %v, want an error naming %s", c.name, svc, err, c.want)
		}
	}
}

// The owner's messages for a start Start refuses on the route, word for word.
const (
	msgNoRoute    = "Choose the scan's route, direct or tor."
	msgTorSession = "A scan through Tor takes no session. The scanners do not check certificates, so a Tor exit " +
		"could read it, and a session names your account. Start it without one, or directly."
	msgUnconfirmed = "An attack scan submits forms with attack payloads, which can send mail and create records " +
		"on the site. Confirm the attack to start it."
)

// msgTorAddresses is the refusal of a Tor scan whose start URLs urls are IP
// addresses.
func msgTorAddresses(urls string) string {
	return "A scan through Tor needs host names, and Tor refuses an address in place of a name. " +
		"These start URLs are IP addresses: " + urls + ". Use host names, or scan directly."
}

// T5: a Tor scan carries no session, since the scanners check no certificate
// and an exit could read it, and names hosts, since Tor's SafeSocks refuses an
// address. It keeps the Attack confirmation. Each refusal queues nothing, and
// what passes is queued with its route.
func TestStartRouteRules(t *testing.T) {
	f := newFixture(t)
	shop := f.site("Shop", "https://shop.example/")
	addressed := f.site("Addressed", "https://93.184.216.34/", "https://example.com/")
	v6 := f.site("V6", "https://shop.example/", "http://[2001:db8::1]:8080/app")
	session := job.Headers{{Name: "Cookie", Value: "sid=abcdef"}}
	cases := []struct {
		name    string
		siteID  int64
		level   job.Level
		route   scan.Route
		confirm bool
		headers job.Headers
		msg     string
	}{
		{"an unset route", shop.ID, job.Safe, 0, false, nil, msgNoRoute},
		{"a route that is not one", shop.ID, job.Safe, scan.RouteTor + 1, false, nil, msgNoRoute},
		{"Tor with a session", shop.ID, job.Safe, scan.RouteTor, false, session, msgTorSession},
		{"Tor at Attack with a session", shop.ID, job.Attack, scan.RouteTor, true, session, msgTorSession},
		{"Tor of an IPv4 address", addressed.ID, job.Safe, scan.RouteTor, false, nil, msgTorAddresses("https://93.184.216.34/")},
		{"Tor of an IPv6 address", v6.ID, job.Safe, scan.RouteTor, false, nil, msgTorAddresses("http://[2001:db8::1]:8080/app")},
		{"Tor at Attack unconfirmed", shop.ID, job.Attack, scan.RouteTor, false, nil, msgUnconfirmed},
	}
	for _, c := range cases {
		_, err := f.svc.Start(t.Context(), c.siteID, c.level, c.route, c.confirm, c.headers)
		if !errors.Is(err, scan.ErrInvalid) || err.Error() != c.msg {
			t.Errorf("%s: Start = %v, want ErrInvalid with %q", c.name, err, c.msg)
		}
	}
	for _, st := range []site.Site{shop, addressed, v6} {
		if scans, err := f.store.ListForSite(t.Context(), st.ID); err != nil || len(scans) != 0 {
			t.Fatalf("site %s has %d scans, %v, want none queued", st.Name, len(scans), err)
		}
	}

	queued := []struct {
		name    string
		siteID  int64
		level   job.Level
		route   scan.Route
		headers job.Headers
	}{
		{"Tor at Attack, confirmed", shop.ID, job.Attack, scan.RouteTor, nil},
		{"direct with a session", shop.ID, job.Safe, scan.RouteDirect, session},
		{"direct of an IP address", addressed.ID, job.Safe, scan.RouteDirect, nil},
	}
	for _, c := range queued {
		sc, err := f.svc.Start(t.Context(), c.siteID, c.level, c.route, true, c.headers)
		if err != nil {
			t.Fatalf("%s: Start: %v", c.name, err)
		}
		if got := f.get(sc.ID); sc.Route != c.route || got.Route != c.route || got.HasSession != (len(c.headers) > 0) {
			t.Errorf("%s: queued %+v, stored %+v, want route %v", c.name, sc, got, c.route)
		}
	}
}

// isolationText is what a Tor scope's Isolation must be: 16 random bytes in
// lowercase hex.
var isolationText = regexp.MustCompile(`^[0-9a-f]{32}$`)

// One field of the scan picks both its scope file and its jobs' proxy, and the
// other lane's scope is cleared before the scan's is published, so egress of
// the other route refuses everything the scan sends it.
func TestScopeFollowsTheRoute(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		f.runWorker()
		st := f.site("Shop", "https://shop.example/")
		steps := func() []string { return f.rec.matching("publish", "clear direct scope", "clear tor scope") }
		lastJobs := func(n int) []job.Job {
			t.Helper()
			out := make([]job.Job, 0, len(names))
			for _, name := range names {
				jobs := f.dir(name).submitted()
				if len(jobs) != n {
					t.Fatalf("%s got %d jobs, want %d", name, len(jobs), n)
				}
				out = append(out, jobs[n-1])
			}
			return out
		}

		tor := f.startOn(scan.RouteTor, st.ID, job.Attack, true, nil)
		torID := strconv.FormatInt(tor.ID, 10)
		if got, want := steps(), []string{"clear direct scope", "publish tor " + torID}; !reflect.DeepEqual(got, want) {
			t.Fatalf("steps = %v, want %v", got, want)
		}
		first := f.torScope.last(t)
		firstIsolation := first.Isolation
		if !isolationText.MatchString(firstIsolation) {
			t.Errorf("the Tor scope's isolation is %q, want 32 hex characters", firstIsolation)
		}
		first.Isolation = ""
		want := egress.Scope{
			ScanID: tor.ID, Hosts: []string{"shop.example"}, Ports: []int{80, 443}, AllowOOB: true,
			Targets: []string{"shop.example:443"},
		}
		if !reflect.DeepEqual(first, want) {
			t.Errorf("the Tor scope = %+v, want %+v with an isolation", first, want)
		}
		for _, j := range lastJobs(1) {
			if j.Proxy != torProxy || !j.Tor {
				t.Errorf("%s's job of the Tor scan names %s, Tor %v, want %s and Tor", j.Scanner, j.Proxy, j.Tor, torProxy)
			}
		}
		if f.scope.live() || !f.torScope.live() {
			t.Fatalf("during the Tor scan the direct lane is live %v and the Tor lane %v", f.scope.live(), f.torScope.live())
		}
		f.endAll(job.Completed, "")
		f.advance(poll)

		direct := f.start(st.ID, job.Safe, false, nil)
		directID := strconv.FormatInt(direct.ID, 10)
		want2 := []string{
			"clear direct scope", "publish tor " + torID, "clear direct scope", "clear tor scope",
			"clear tor scope", "publish direct " + directID,
		}
		if got := steps(); !reflect.DeepEqual(got, want2) {
			t.Fatalf("steps = %v, want %v", got, want2)
		}
		if got := f.scope.last(t); got.Isolation != "" || got.AllowOOB {
			t.Errorf("the direct Safe scope = %+v, want no isolation and no OOB", got)
		}
		for _, j := range lastJobs(2) {
			if j.Proxy != proxy || j.Tor {
				t.Errorf("%s's job of the direct scan names %s, Tor %v, want %s and not Tor", j.Scanner, j.Proxy, j.Tor, proxy)
			}
		}
		if !f.scope.live() || f.torScope.live() {
			t.Fatalf("during the direct scan the direct lane is live %v and the Tor lane %v", f.scope.live(), f.torScope.live())
		}
		f.endAll(job.Completed, "")
		f.advance(poll)

		// Each Tor scan gets a nonce of its own, so no two share a circuit.
		f.startOn(scan.RouteTor, st.ID, job.Safe, false, nil)
		second := f.torScope.last(t)
		if !isolationText.MatchString(second.Isolation) || second.Isolation == firstIsolation {
			t.Errorf("the second Tor scan's isolation is %q, the first's %q, want two different nonces",
				second.Isolation, firstIsolation)
		}
	})
}

// A scan's end clears every lane's scope, the other route's as well as its
// own, however it ends: run out, or abandoned when the worker stops.
func TestEndClearsEveryLane(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		stop := f.runWorker()
		st := f.site("Shop", "https://shop.example/")

		tor := f.startOn(scan.RouteTor, st.ID, job.Safe, false, nil)
		// A scope on the direct lane while the Tor scan runs, as a clear that
		// failed could leave.
		if err := f.scope.Publish(egress.Scope{ScanID: tor.ID}); err != nil {
			t.Fatal(err)
		}
		f.endAll(job.Completed, "")
		f.advance(poll)
		wantStatus(t, f.get(tor.ID), scan.Completed)
		if f.scope.live() || f.torScope.live() {
			t.Fatalf("after the Tor scan the direct lane is live %v and the Tor lane %v", f.scope.live(), f.torScope.live())
		}
		n := strconv.FormatInt(tor.ID, 10)
		want := []string{"refusals tor " + n, "clear direct scope", "clear tor scope"}
		if got := f.rec.matching("refusals", "clear direct scope", "clear tor scope"); !reflect.DeepEqual(got[len(got)-3:], want) {
			t.Fatalf("the end's steps = %v, want them to end %v", got, want)
		}

		f.startOn(scan.RouteTor, st.ID, job.Safe, false, nil)
		if err := f.scope.Publish(egress.Scope{ScanID: tor.ID}); err != nil {
			t.Fatal(err)
		}
		stop()
		if f.scope.live() || f.torScope.live() {
			t.Fatalf("after the worker stopped the direct lane is live %v and the Tor lane %v", f.scope.live(), f.torScope.live())
		}
	})
}

// A Tor job's deadline is flat, whatever the number of start URLs, at the Tor
// rate. A direct one's grows with them.
func TestTorLimitsAreFlat(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		f.runWorker()
		st := f.site("Shop", "https://a.example/", "https://b.example/", "https://c.example/")

		begin := time.Now()
		f.startOn(scan.RouteTor, st.ID, job.Safe, false, nil)
		for name, deadline := range map[string]time.Duration{zap.Name: 6 * time.Hour, nuclei.Name: 6 * time.Hour, testssl.Name: 2 * time.Hour} {
			jobs := f.dir(name).submitted()
			if len(jobs) != 1 || !jobs[0].Deadline.Equal(begin.Add(deadline)) {
				t.Errorf("%s's Tor job = %+v, want its deadline %v out", name, jobs, deadline)
				continue
			}
			if want := (job.Rate{RequestsPerSecond: 5, Concurrency: 4}); jobs[0].Rate != want {
				t.Errorf("%s's Tor job runs at %+v, want %+v", name, jobs[0].Rate, want)
			}
		}
		f.endAll(job.Completed, "")
		f.advance(poll)

		begin = time.Now()
		f.start(st.ID, job.Safe, false, nil)
		if jobs := f.dir(zap.Name).submitted(); len(jobs) != 2 || !jobs[1].Deadline.Equal(begin.Add(3*30*time.Minute)) {
			t.Errorf("zap's direct job of three start URLs = %+v, want its deadline 90 min out", jobs)
		}
	})
}

// A scan whose other lane's scope cannot be cleared fails before it publishes
// its own or writes a job, so two egresses never hold a scope at once.
func TestScanFailsWhenTheOtherLaneCannotClear(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		f.torScope.failClear(errors.New("read-only file system"))
		f.runWorker()
		sc := f.start(f.site("Shop", "https://shop.example/").ID, job.Safe, false, nil)

		if got := f.get(sc.ID); got.Status != scan.Failed ||
			got.Error != "Outrider could not clear the scope of the other route's egress" {
			t.Fatalf("scan = %v %q, want failed for the other lane's scope", got.Status, got.Error)
		}
		if steps := f.rec.matching("publish", "submit"); len(steps) != 0 {
			t.Fatalf("steps = %v, want no scope published and no job written", steps)
		}
	})
}

// The running scan keeps the nonce its Tor scope carries, which the exits a
// Tor scan used are read by, and a direct scan keeps none.
func TestRunningScanKeepsItsIsolation(t *testing.T) {
	f := newFixture(t)
	st := f.site("Shop", "https://shop.example/")
	for route, lane := range map[scan.Route]*fakeScope{scan.RouteTor: f.torScope, scan.RouteDirect: f.scope} {
		sc, err := f.store.Enqueue(t.Context(), st.ID, job.Safe, route, false, st.URLs, st.Hosts, names)
		if err != nil {
			t.Fatalf("Enqueue: %v", err)
		}
		markRunning(t, f.store, sc.ID)
		isolation, err := f.svc.Begin(t.Context(), sc)
		if err != nil {
			t.Fatalf("begin the %v scan: %v", route, err)
		}
		published := lane.last(t)
		if published.ScanID != sc.ID || isolation != published.Isolation {
			t.Errorf("the %v scan keeps %q, its scope %+v carries %q", route, isolation, published, published.Isolation)
		}
		if tor := route == scan.RouteTor; isolationText.MatchString(isolation) != tor {
			t.Errorf("the %v scan keeps %q, want a nonce only through Tor", route, isolation)
		}
	}
}

// msgTorNotReady is the refusal of a Tor scan while Tor has not finished
// bootstrapping, reports its network down, or cannot be asked.
const msgTorNotReady = "Tor is not ready, or reports its network down, so a scan through it cannot start. " +
	"Try again in a few minutes, or scan directly."

// Four exits, as torcontrol reads them.
var (
	exitAlpha   = torcontrol.Exit{Fingerprint: "A1B2C3D4E5F60718293A4B5C6D7E8F9012345678", Nickname: "ExitAlpha", Address: "198.51.100.23"}
	exitBravo   = torcontrol.Exit{Fingerprint: "3C4D5E6F708192A3B4C5D6E7F8091A2B3C4D5E6F", Nickname: "ExitBravo", Address: "203.0.113.41"}
	exitCharlie = torcontrol.Exit{Fingerprint: "9A8B7C6D5E4F30211203F4E5D6C7B8A9F0E1D2C3", Nickname: "ExitCharlie", Address: "192.0.2.77"}
	exitDelta   = torcontrol.Exit{Fingerprint: "0F1E2D3C4B5A69788796A5B4C3D2E1F00F1E2D3C", Nickname: "ExitDelta", Address: "198.51.100.99"}
)

// T12, in the gate: a Tor scan is refused while Tor has not bootstrapped, or
// its control socket cannot answer, and nothing is queued. A direct scan does
// not wait for Tor.
func TestStartRefusesTorWhenTorIsNotReady(t *testing.T) {
	f := newFixture(t)
	a := f.api()
	shop := f.site("Shop", "https://shop.example/")
	cases := []struct {
		name string
		err  error
	}{
		{"still bootstrapping", nil},
		{"the control socket fails", errors.New("dial tor's control socket: no such file or directory")},
	}
	for _, c := range cases {
		f.tor.setReady(false, c.err)
		_, err := f.svc.Start(t.Context(), shop.ID, job.Safe, scan.RouteTor, false, nil)
		if !errors.Is(err, scan.ErrInvalid) || err.Error() != msgTorNotReady {
			t.Errorf("%s: Start = %v, want ErrInvalid with %q", c.name, err, msgTorNotReady)
		}
		wantError(t, a.do(http.MethodPost, sitePath(shop.ID), `{"level":"safe","route":"tor"}`), http.StatusBadRequest,
			msgTorNotReady)
	}
	if scans, err := f.store.ListForSite(t.Context(), shop.ID); err != nil || len(scans) != 0 {
		t.Fatalf("site has %d scans, %v, want none queued", len(scans), err)
	}
	if _, err := f.svc.Start(t.Context(), shop.ID, job.Safe, scan.RouteDirect, false, nil); err != nil {
		t.Fatalf("a direct scan while Tor is not ready: Start = %v, want it queued", err)
	}
}

// Tor can stop between the start and the worker's pickup. The worker asks
// again before it clears, publishes or writes anything, and fails the scan
// with no job and no scope. Its end still asks Tor for new circuits.
func TestTorScanChecksReadinessBeforeAnyJob(t *testing.T) {
	cases := []struct {
		name string
		err  error
	}{
		{"still bootstrapping", nil},
		{"the control socket fails", errors.New("dial tor's control socket: connection refused")},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newFixture(t)
				sc := f.startOn(scan.RouteTor, f.site("Shop", "https://shop.example/").ID, job.Safe, false, nil)
				f.tor.setReady(false, c.err)
				f.runWorker()
				synctest.Wait()

				if got := f.get(sc.ID); got.Status != scan.Failed || got.Error != "Tor was not ready when the scan was to start" {
					t.Fatalf("scan = %v %q, want failed for Tor not ready", got.Status, got.Error)
				}
				if steps := f.rec.matching("publish", "submit"); len(steps) != 0 {
					t.Fatalf("steps = %v, want no scope published and no job written", steps)
				}
				steps := f.rec.matching("tor ready", "clear", "publish", "submit")
				if len(steps) < 2 || !reflect.DeepEqual(steps[:2], []string{"tor ready", "tor ready"}) {
					t.Fatalf("steps = %v, want the start's check, then the worker's before anything it clears", steps)
				}
				if got := f.rec.matching("tor newnym"); len(got) != 1 {
					t.Fatalf("Tor got %v, want one NEWNYM at the scan's end", got)
				}
			})
		})
	}
}

// Every end of a Tor scan, completed, failed, cancelled or abandoned at the
// worker's stop, asks Tor for new circuits once, after the Tor scope is
// cleared, and the stop does not cut the request short.
func TestTorScanEndsWithNewIdentity(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		stop := f.runWorker()
		st := f.site("Shop", "https://shop.example/")
		ended := 0
		wantNewnym := func(how string) {
			t.Helper()
			ended++
			if got := f.rec.matching("tor newnym", "tor cancelled newnym"); len(got) != ended || slices.Contains(got, "tor cancelled newnym") {
				t.Fatalf("after the %s scan Tor got %v, want %d NEWNYMs, each under a live context", how, got, ended)
			}
			steps := f.rec.matching("clear tor scope", "tor newnym")
			if n := len(steps); n < 2 || steps[n-2] != "clear tor scope" || steps[n-1] != "tor newnym" {
				t.Fatalf("after the %s scan the steps are %v, want them to end with the Tor scope's clear, then NEWNYM", how, steps)
			}
		}

		done := f.startOn(scan.RouteTor, st.ID, job.Safe, false, nil)
		f.endAll(job.Completed, "")
		f.advance(poll)
		wantStatus(t, f.get(done.ID), scan.Completed)
		wantNewnym("completed")

		failed := f.startOn(scan.RouteTor, st.ID, job.Safe, false, nil)
		f.endAll(job.Failed, "the tool exited with status 1")
		f.advance(poll)
		wantStatus(t, f.get(failed.ID), scan.Failed)
		wantNewnym("failed")

		cancelled := f.startOn(scan.RouteTor, st.ID, job.Safe, false, nil)
		f.cancel(cancelled.ID)
		f.endAll(job.Cancelled, "")
		f.advance(poll)
		wantStatus(t, f.get(cancelled.ID), scan.Cancelled)
		wantNewnym("cancelled")

		abandoned := f.startOn(scan.RouteTor, st.ID, job.Safe, false, nil)
		stop()
		wantStatus(t, f.get(abandoned.ID), scan.Running)
		wantNewnym("abandoned")
	})
}

// While a Tor scan runs, the worker reads its exits every ExitSample by the
// nonce its scope carries, and once more at its end. The view lists each exit
// once, in the order first seen. The nonce reaches no log line and no table.
func TestTorScanRecordsExits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		logs := captureLogs(t)
		f := newFixture(t)
		f.runWorker()
		a := f.api()
		sc := f.startOn(scan.RouteTor, f.site("Shop", "https://shop.example/").ID, job.Safe, false, nil)
		nonce := f.torScope.last(t).Isolation

		f.tor.setExits([]torcontrol.Exit{exitAlpha, exitBravo}, nil)
		f.advance(exitSample)
		if got, want := a.view(sc.ID).Exits, exitsJSON(exitAlpha, exitBravo); !reflect.DeepEqual(got, want) {
			t.Fatalf("after the first sample the exits = %+v, want %+v", got, want)
		}
		f.tor.setExits([]torcontrol.Exit{exitBravo, exitCharlie}, nil)
		f.advance(exitSample)
		if got, want := a.view(sc.ID).Exits, exitsJSON(exitAlpha, exitBravo, exitCharlie); !reflect.DeepEqual(got, want) {
			t.Fatalf("after the second sample the exits = %+v, want %+v", got, want)
		}

		f.tor.setExits([]torcontrol.Exit{exitCharlie, exitDelta}, nil)
		f.endAll(job.Completed, "")
		f.advance(poll)
		v := a.view(sc.ID)
		if want := exitsJSON(exitAlpha, exitBravo, exitCharlie, exitDelta); v.Status != "completed" || !reflect.DeepEqual(v.Exits, want) {
			t.Fatalf("once ended, the view = %+v, want completed with exits %+v", v, want)
		}
		asked := f.tor.asked()
		if len(asked) != 3 {
			t.Fatalf("Exits was asked %d times, want two samples and the end's read", len(asked))
		}
		for _, isolation := range asked {
			if isolation != nonce {
				t.Errorf("Exits was asked for %q, want the scope's nonce %q", isolation, nonce)
			}
		}
		if strings.Contains(logs.String(), nonce) {
			t.Error("a log line holds the scan's nonce")
		}
		assertNotStored(t, f.db, nonce)
	})
}

// A read of the exits that fails is logged once for each change of error,
// and the scan runs on to its end.
func TestExitSamplingFailureDoesNotStopTheScan(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		logs := captureLogs(t)
		f := newFixture(t)
		f.runWorker()
		a := f.api()
		sc := f.startOn(scan.RouteTor, f.site("Shop", "https://shop.example/").ID, job.Safe, false, nil)
		const msg = "cannot record the exits of the scan's circuits"
		logged := func(want int) {
			t.Helper()
			if n := withMessage(logs.records(t), msg); n != want {
				t.Fatalf("%q logged %d times, want %d", msg, n, want)
			}
		}

		gone := errors.New("dial tor's control socket: connection refused")
		f.tor.setExits(nil, gone)
		f.advance(3 * exitSample)
		wantStatus(t, f.get(sc.ID), scan.Running)
		logged(1)
		internal := errors.New("getinfo circuit-status: tor answered 551 Internal error")
		f.tor.setExits(nil, internal)
		f.advance(exitSample)
		logged(2)
		f.tor.setExits([]torcontrol.Exit{exitAlpha}, nil)
		f.advance(exitSample)
		if got, want := a.view(sc.ID).Exits, exitsJSON(exitAlpha); !reflect.DeepEqual(got, want) {
			t.Fatalf("after a read that worked the exits = %+v, want %+v", got, want)
		}
		// The same error after a read that worked is news again.
		f.tor.setExits(nil, internal)
		f.advance(exitSample)
		logged(3)

		f.endAll(job.Completed, "")
		f.advance(poll)
		wantStatus(t, f.get(sc.ID), scan.Completed)
		for _, rec := range logs.records(t) {
			if rec["msg"] == msg && (rec["level"] != "WARN" || rec["scan_id"] != float64(sc.ID)) {
				t.Errorf("log line %v, want a warning with the scan's id", rec)
			}
		}
	})
}

// A direct scan never asks Tor anything, and its view's exits are an empty
// list.
func TestDirectScanNeverTouchesTor(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		f.runWorker()
		a := f.api()
		sc := f.start(f.site("Shop", "https://shop.example/").ID, job.Safe, false, nil)
		f.advance(2 * exitSample)
		f.endAll(job.Completed, "")
		f.advance(poll)
		wantStatus(t, f.get(sc.ID), scan.Completed)
		if n := f.tor.callCount(); n != 0 {
			t.Fatalf("a direct scan made %d calls to Tor, want none", n)
		}
		if body := a.do(http.MethodGet, scanPath(sc.ID), "").Body.String(); !strings.Contains(body, `"exits":[]`) {
			t.Fatalf("the direct scan's view = %s, want an empty exits list", body)
		}
	})
}

// torDownLimit is how long Tor may stay not ready, at every ask, before a
// running Tor scan fails, and msgTorDown that failure's reason, word for word.
const (
	torDownLimit = 2 * time.Minute
	msgTorDown   = "Tor was not ready, or reported its network down, for 2 minutes, so the scan stopped."
)

// T12, live: Tor stopped mid-scan and the scan never ended, its scanners
// failing at their rate until the job's 6-hour limit. The worker now asks Tor
// at each exit sample, and a Tor that stays not ready for torDownLimit, from
// the first ask that found it so, fails the scan as a failure the worker
// cannot recover from: its end clears the job directories, which stops every
// open job, and runs no end probe. A run that ended before keeps its state. A
// failed scan never reads clean: the view says failed, with the reason.
func TestTorScanFailsWhenTorStaysDown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		f.runWorker()
		a := f.api()
		sc := f.startOn(scan.RouteTor, f.site("Shop", "https://shop.example/").ID, job.Safe, false, nil)
		f.dir(testssl.Name).end(t, job.Completed, "", fnd(testssl.Name, "BREACH", "shop.example", "https://shop.example/"))
		f.advance(poll)
		wantRun(t, f.get(sc.ID), testssl.Name, scan.RunCompleted)

		f.tor.setReady(false, errors.New("dial tor's control socket: connection refused"))
		// The ask at this sample is the first to find Tor not ready.
		f.advance(exitSample - poll)
		f.advance(torDownLimit - exitSample)
		wantStatus(t, f.get(sc.ID), scan.Running)
		if c := f.dir(zap.Name).cleared(); c != 1 {
			t.Fatalf("zap's directory was cleared %d times before the limit, want only before its job", c)
		}
		f.advance(exitSample)

		got := f.get(sc.ID)
		if got.Status != scan.Failed || got.Error != msgTorDown {
			t.Fatalf("scan = %v %q, want failed with %q", got.Status, got.Error, msgTorDown)
		}
		for _, n := range []string{zap.Name, nuclei.Name} {
			if r := wantRun(t, got, n, scan.RunFailed); r.Error != msgTorDown {
				t.Errorf("%s run error = %q, want %q", n, r.Error, msgTorDown)
			}
			if c := f.dir(n).cleared(); c != 2 {
				t.Errorf("%s's directory was cleared %d times, want before its job and at the scan's end", n, c)
			}
		}
		wantRun(t, got, testssl.Name, scan.RunCompleted)
		if v := a.view(sc.ID); v.Status != "failed" || v.Error != msgTorDown {
			t.Errorf("the view = %+v, want failed with %q", v, msgTorDown)
		}
		if f.torScope.live() {
			t.Error("the Tor scope is still published after the scan failed")
		}
		if r := rounds(f.torProber, sc.ID); !reflect.DeepEqual(r, []egress.ProbeRound{egress.ProbeStart}) {
			t.Errorf("the scan was probed %v, want the start alone", r)
		}
		if got := f.rec.matching("tor newnym"); len(got) != 1 {
			t.Errorf("Tor got %v, want one NEWNYM at the scan's end", got)
		}
	})
}

// A Tor that comes back within torDownLimit leaves the scan running, and one
// ready answer starts the count again, so two short outages never add up to
// the limit. The scan then ends as its runs say.
func TestTorDownForLessThanTheLimitLeavesTheScanRunning(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		f.runWorker()
		sc := f.startOn(scan.RouteTor, f.site("Shop", "https://shop.example/").ID, job.Safe, false, nil)

		f.tor.setReady(false, nil)
		f.advance(time.Minute)
		f.tor.setReady(true, nil)
		f.advance(exitSample)
		f.tor.setReady(false, errors.New("dial tor's control socket: connection refused"))
		// From the first ask of the first outage this is past the limit, but
		// the ready answer between the two started the count again.
		f.advance(torDownLimit - exitSample)
		wantStatus(t, f.get(sc.ID), scan.Running)
		for _, n := range names {
			if c := f.dir(n).cleared(); c != 1 {
				t.Fatalf("%s's directory was cleared %d times, want only before its job", n, c)
			}
		}

		f.tor.setReady(true, nil)
		f.endAll(job.Completed, "")
		f.advance(poll)
		got := f.get(sc.ID)
		wantStatus(t, got, scan.Completed)
		wantNotBlocked(t, got)
	})
}

// A direct scan never asks Tor whether it is ready, however long it runs,
// and Tor that is down never fails it.
func TestDirectScanIgnoresTorDown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		f.tor.setReady(false, errors.New("dial tor's control socket: connection refused"))
		f.runWorker()
		sc := f.start(f.site("Shop", "https://shop.example/").ID, job.Safe, false, nil)
		f.advance(torDownLimit + 2*exitSample)
		wantStatus(t, f.get(sc.ID), scan.Running)
		f.endAll(job.Completed, "")
		f.advance(poll)
		wantStatus(t, f.get(sc.ID), scan.Completed)
		if n := f.tor.callCount(); n != 0 {
			t.Fatalf("a direct scan made %d calls to Tor, want none", n)
		}
	})
}

// The owner's cancel during an outage ends the scan cancelled, never failed,
// even when the scanners take past torDownLimit to hand back what they found.
func TestCancelWhileTorIsDownEndsCancelled(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		f.runWorker()
		sc := f.startOn(scan.RouteTor, f.site("Shop", "https://shop.example/").ID, job.Safe, false, nil)
		f.tor.setReady(false, errors.New("dial tor's control socket: connection refused"))
		f.advance(time.Minute)

		f.cancel(sc.ID)
		f.advance(torDownLimit)
		wantStatus(t, f.get(sc.ID), scan.Running)
		f.endAll(job.Cancelled, "")
		f.advance(poll)
		got := f.get(sc.ID)
		if got.Status != scan.Cancelled || got.Error != "" {
			t.Fatalf("scan = %v %q, want cancelled with no error", got.Status, got.Error)
		}
		for _, n := range names {
			wantRun(t, got, n, scan.RunCancelled)
		}
	})
}

// R21: the ask that crosses torDownLimit hangs on the control socket, and
// the owner's cancel arrives meanwhile. The sample's branch settles no cancel,
// so the cancel is queued, not taken, when the ask returns. It wins, as one
// taken a moment sooner would have: the scan's jobs are cancelled and it ends
// cancelled, never failed.
func TestCancelDuringTheAskThatCrossesTheLimitEndsCancelled(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		f.runWorker()
		sc := f.startOn(scan.RouteTor, f.site("Shop", "https://shop.example/").ID, job.Safe, false, nil)
		f.tor.setReady(false, errors.New("dial tor's control socket: connection refused"))
		// The first ask that finds Tor not ready, then every one before the
		// ask that reaches the limit.
		f.advance(torDownLimit)
		wantStatus(t, f.get(sc.ID), scan.Running)

		gate := make(chan struct{})
		f.tor.mu.Lock()
		f.tor.readyGate = gate
		f.tor.mu.Unlock()
		f.advance(exitSample)
		if err := f.svc.Cancel(t.Context(), sc.ID); err != nil {
			t.Fatalf("Cancel: %v", err)
		}
		f.tor.mu.Lock()
		f.tor.readyGate = nil
		f.tor.mu.Unlock()
		close(gate)
		synctest.Wait()

		wantStatus(t, f.get(sc.ID), scan.Running)
		for _, n := range names {
			if c := f.dir(n).cancelled(); c != 1 {
				t.Errorf("%s got %d cancels, want 1", n, c)
			}
		}
		f.endAll(job.Cancelled, "")
		f.advance(poll)
		got := f.get(sc.ID)
		if got.Status != scan.Cancelled || got.Error != "" {
			t.Fatalf("scan = %v %q, want cancelled with no error", got.Status, got.Error)
		}
	})
}

// The worker's log lines about Tor's readiness mid-scan, word for word.
const (
	logTorDown      = "Tor is not ready mid-scan, and the scan fails if it stays so"
	logTorBack      = "Tor is ready again"
	logTorDownAtEnd = "Tor was still not ready when the scan ended"
	logAskFailed    = "cannot ask Tor whether it is ready"
)

// While Tor is down the worker asks every ExitSample, and logs once when an
// outage starts, with the ask's error, and once when it ends, Tor back or the
// scan over, never once an ask: T12's hand run logged a line every 15 s.
func TestTorDownIsLoggedOnceAnOutage(t *testing.T) {
	refused := errors.New("dial tor's control socket: connection refused")
	logged := func(t *testing.T, logs *logBuffer, want map[string]int) {
		t.Helper()
		recs := logs.records(t)
		for msg, n := range want {
			if got := withMessage(recs, msg); got != n {
				t.Errorf("%q logged %d times, want %d", msg, got, n)
			}
		}
	}
	t.Run("back, then down as the scan ends", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			logs := captureLogs(t)
			f := newFixture(t)
			f.runWorker()
			sc := f.startOn(scan.RouteTor, f.site("Shop", "https://shop.example/").ID, job.Safe, false, nil)

			f.tor.setReady(false, refused)
			f.advance(time.Minute)
			logged(t, logs, map[string]int{logTorDown: 1, logAskFailed: 0, logTorBack: 0})
			for _, rec := range logs.records(t) {
				if rec["msg"] == logTorDown && (rec["level"] != "WARN" || rec["scan_id"] != float64(sc.ID) ||
					rec["error"] != refused.Error()) {
					t.Errorf("the outage's start is logged as %v, want a warning with the scan's id and the error", rec)
				}
			}
			f.tor.setReady(true, nil)
			f.advance(2 * exitSample)
			logged(t, logs, map[string]int{logTorDown: 1, logTorBack: 1})

			f.tor.setReady(false, nil)
			f.advance(2 * exitSample)
			f.endAll(job.Completed, "")
			f.advance(poll)
			wantStatus(t, f.get(sc.ID), scan.Completed)
			logged(t, logs, map[string]int{logTorDown: 2, logTorBack: 1, logTorDownAtEnd: 1, logAskFailed: 0})
		})
	})
	t.Run("down until the scan fails", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			logs := captureLogs(t)
			f := newFixture(t)
			f.runWorker()
			sc := f.startOn(scan.RouteTor, f.site("Shop", "https://shop.example/").ID, job.Safe, false, nil)
			f.tor.setReady(false, refused)
			f.advance(exitSample + torDownLimit)
			wantStatus(t, f.get(sc.ID), scan.Failed)
			logged(t, logs, map[string]int{logTorDown: 1, logTorBack: 0, logTorDownAtEnd: 1, logAskFailed: 0})
		})
	})
	// After a cancel the worker stops asking, and a stop of the worker
	// leaves the scan for Recover, so neither knows Tor's state at the end,
	// and neither says Tor was still down.
	t.Run("cancelled during an outage", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			logs := captureLogs(t)
			f := newFixture(t)
			f.runWorker()
			sc := f.startOn(scan.RouteTor, f.site("Shop", "https://shop.example/").ID, job.Safe, false, nil)
			f.tor.setReady(false, refused)
			f.advance(time.Minute)
			f.cancel(sc.ID)
			f.endAll(job.Cancelled, "")
			f.advance(poll)
			wantStatus(t, f.get(sc.ID), scan.Cancelled)
			logged(t, logs, map[string]int{logTorDown: 1, logTorDownAtEnd: 0})
		})
	})
	t.Run("the worker stops during an outage", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			logs := captureLogs(t)
			f := newFixture(t)
			stop := f.runWorker()
			sc := f.startOn(scan.RouteTor, f.site("Shop", "https://shop.example/").ID, job.Safe, false, nil)
			f.tor.setReady(false, refused)
			f.advance(time.Minute)
			stop()
			wantStatus(t, f.get(sc.ID), scan.Running)
			logged(t, logs, map[string]int{logTorDown: 1, logTorDownAtEnd: 0})
		})
	})
}

func TestNewServiceRefusesANonPositiveExitSample(t *testing.T) {
	for _, d := range []time.Duration{0, -exitSample} {
		cfg := testConfig
		cfg.ExitSample = d
		svc, err := scan.NewService(nil, nil, nil, nil, someLanes(), idleTor(), cfg)
		if err == nil || svc != nil || !strings.Contains(err.Error(), "ExitSample") {
			t.Errorf("ExitSample %v: NewService = %v, %v, want an error naming ExitSample", d, svc, err)
		}
	}
}

// Start and the status route call Tor from request goroutines, and the worker
// from its own, so a service without Tor's control socket is refused at its
// construction rather than failing at the first call.
func TestNewServiceRefusesANilTor(t *testing.T) {
	svc, err := scan.NewService(nil, nil, nil, nil, someLanes(), nil, testConfig)
	if err == nil || svc != nil || !strings.Contains(err.Error(), "no Tor control client") {
		t.Fatalf("NewService without Tor = %v, %v, want an error naming the missing Tor control client", svc, err)
	}
}

// A worker that stops after it marked a Tor scan running and before it asked
// Tor is stopping, not looking at a Tor that is not ready: it asks nothing,
// publishes nothing, and the scan stays running for Recover.
func TestBeginStopsWhenTheWorkerStops(t *testing.T) {
	f := newFixture(t)
	st := f.site("Shop", "https://shop.example/")
	sc, err := f.store.Enqueue(t.Context(), st.ID, job.Safe, scan.RouteTor, false, st.URLs, st.Hosts, names)
	if err != nil {
		t.Fatalf("Enqueue: %v", err)
	}
	markRunning(t, f.store, sc.ID)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := f.svc.Begin(ctx, sc); !errors.Is(err, scan.ErrStopping) {
		t.Fatalf("Begin after the stop = %v, want the worker's stop", err)
	}
	if steps := f.rec.matching("tor", "publish", "clear", "probe", "submit"); len(steps) != 0 {
		t.Fatalf("steps = %v, want nothing asked, cleared, published, probed or written", steps)
	}
	wantStatus(t, f.get(sc.ID), scan.Running)
}

// A stop that lands on an exit sample's tick, or during the read it starts,
// logs no failure to read the exits: the stop is why the read failed, and the
// end reads them once more, under a context the stop does not end. The select
// between the tick and the stop is random, so each round tries it again, and
// the last case stops the worker inside the read itself.
func TestStopOnAnExitSampleLogsNoExitFailure(t *testing.T) {
	const msg = "cannot record the exits of the scan's circuits"
	t.Run("the stop lands during the read", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			logs := captureLogs(t)
			f := newFixture(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := safego.Go(func() error { return f.svc.Run(ctx) })
			sc := f.startOn(scan.RouteTor, f.site("Shop", "https://shop.example/").ID, job.Safe, false, nil)
			f.tor.mu.Lock()
			f.tor.duringExits = cancel
			f.tor.mu.Unlock()
			f.advance(exitSample)
			if err := <-done; err != nil {
				t.Fatalf("Run: %v", err)
			}
			wantStatus(t, f.get(sc.ID), scan.Running)
			if got := f.rec.matching("tor cancelled exits"); len(got) != 1 {
				t.Fatalf("Tor got %v, want the one read the stop cut short", got)
			}
			if n := withMessage(logs.records(t), msg); n != 0 {
				t.Fatalf("the stop logged %d failures to read the exits, want none", n)
			}
		})
	})
	for i := range 16 {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				logs := captureLogs(t)
				f := newFixture(t)
				ctx, cancel := context.WithDeadline(t.Context(), time.Now().Add(exitSample))
				defer cancel()
				done := safego.Go(func() error { return f.svc.Run(ctx) })
				sc := f.startOn(scan.RouteTor, f.site("Shop", "https://shop.example/").ID, job.Safe, false, nil)
				f.advance(exitSample)
				if err := <-done; err != nil {
					t.Fatalf("Run: %v", err)
				}
				wantStatus(t, f.get(sc.ID), scan.Running)
				if n := withMessage(logs.records(t), msg); n != 0 {
					t.Fatalf("the stop logged %d failures to read the exits, want none", n)
				}
			})
		})
	}
}

// A run's certificates are stored when the worker settles the run, while the
// scan still runs, each on its host and port.
func TestSettleStoresTheRunsCertificates(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		f.runWorker()
		sc := f.start(f.site("Shop", "https://shop.example/", "https://api.example:8443/v1").ID, job.Safe, false, nil)
		certs := []job.Certificate{
			certAt("api.example", 8443, 'b'), certAt("shop.example", 443, 'a'), certAt("shop.example", 443, 'c'),
		}
		f.dir(testssl.Name).endCertified(t, job.Completed, certs...)
		f.advance(poll)
		wantStatus(t, f.get(sc.ID), scan.Running)
		if got := storedCertificates(t, f.db, sc.ID); !reflect.DeepEqual(got, certs) {
			t.Fatalf("once testssl's run settled, stored %+v, want %+v", got, certs)
		}
		f.dir(zap.Name).end(t, job.Completed, "")
		f.dir(nuclei.Name).end(t, job.Completed, "")
		f.advance(poll)
		wantStatus(t, f.get(sc.ID), scan.Completed)
		if got := storedCertificates(t, f.db, sc.ID); !reflect.DeepEqual(got, certs) {
			t.Fatalf("once the scan ended, stored %+v, want %+v", got, certs)
		}
	})
}

// A run that did not complete may have reached only some of a host's
// certificates, which would read as a change, so none of its certificates is
// stored and the scan compares nothing.
func TestCertificatesOfARunThatDidNotCompleteAreNotStored(t *testing.T) {
	for _, st := range []job.State{job.Cancelled, job.TimedOut, job.Failed} {
		t.Run(st.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newFixture(t)
				f.runWorker()
				shop := f.site("Shop", "https://shop.example/")
				first := f.start(shop.ID, job.Safe, false, nil)
				f.dir(testssl.Name).endCertified(t, job.Completed, certAt("shop.example", 443, 'a'), certAt("shop.example", 443, 'b'))
				f.dir(zap.Name).end(t, job.Completed, "")
				f.dir(nuclei.Name).end(t, job.Completed, "")
				f.advance(poll)
				wantStatus(t, f.get(first.ID), scan.Completed)

				short := f.start(shop.ID, job.Safe, false, nil)
				f.dir(testssl.Name).endCertified(t, st, certAt("shop.example", 443, 'a'))
				f.dir(zap.Name).end(t, job.Completed, "")
				f.dir(nuclei.Name).end(t, job.Completed, "")
				f.advance(poll)
				done := f.get(short.ID)
				wantStatus(t, done, scan.Completed)
				if got := storedCertificates(t, f.db, short.ID); len(got) != 0 {
					t.Fatalf("a run that ended %v stored %+v, want none", st, got)
				}
				if certChanged(t, f.store, done) {
					t.Fatal("the scan whose testssl run did not complete reads as a changed certificate")
				}
			})
		})
	}
}

// status.json is written by the scanner's container, so the worker keeps only
// certificates whose fingerprint is 64 lowercase hex characters on a host and
// port of the scan's targets, the host compared as onHosts compares a
// finding's. It logs how many it dropped at warn, naming the job and none of
// the values.
func TestCertificatesOnOtherHostsAreDropped(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		logs := captureLogs(t)
		f := newFixture(t)
		f.runWorker()
		sc := f.start(f.site("Shop", "https://shop.example/", "https://[2001:db8::1]/").ID, job.Safe, false, nil)
		var (
			otherHost = "cdn.example"
			upper     = strings.Repeat("E", 64)
			notHex    = strings.Repeat("g", 64)
		)
		f.dir(testssl.Name).endCertified(t, job.Completed,
			certAt("shop.example", 443, 'a'),
			certAt("SHOP.example.", 443, 'b'),
			certAt("2001:db8::1", 443, 'c'),
			certAt(otherHost, 443, 'd'),
			certAt("shop.example", 8443, 'd'),
			certAt("", 443, 'd'),
			certAt("[2001:db8::1]", 443, 'd'),
			job.Certificate{Host: "shop.example", Port: 443, SHA256: upper},
			job.Certificate{Host: "shop.example", Port: 443, SHA256: notHex},
			job.Certificate{Host: "shop.example", Port: 443, SHA256: hexOf('d')[1:]},
			job.Certificate{Host: "shop.example", Port: 443, SHA256: hexOf('d') + "\n"},
			job.Certificate{Host: "shop.example", Port: 443},
		)
		f.dir(zap.Name).end(t, job.Completed, "")
		f.dir(nuclei.Name).end(t, job.Completed, "")
		f.advance(poll)

		wantStatus(t, f.get(sc.ID), scan.Completed)
		want := []job.Certificate{
			certAt("2001:db8::1", 443, 'c'), certAt("shop.example", 443, 'a'), certAt("shop.example", 443, 'b'),
		}
		if got := storedCertificates(t, f.db, sc.ID); !reflect.DeepEqual(got, want) {
			t.Fatalf("stored %+v, want %+v", got, want)
		}
		var warned int
		for _, rec := range logs.records(t) {
			if rec["msg"] != "dropped certificates that are not SHA-256 fingerprints on the scan's targets" {
				continue
			}
			warned++
			wantJob := strconv.FormatInt(sc.ID, 10) + "-" + testssl.Name
			if rec["level"] != "WARN" || rec["scan_id"] != float64(sc.ID) || rec["scanner"] != testssl.Name ||
				rec["job_id"] != wantJob || rec["dropped"] != float64(9) {
				t.Errorf("the drop is logged as %v, want a warning naming job %s with 9 dropped", rec, wantJob)
			}
		}
		if warned != 1 {
			t.Fatalf("the drop was logged %d times, want once", warned)
		}
		for _, v := range []string{otherHost, hexOf('d')[1:], upper, notHex} {
			if strings.Contains(logs.String(), v) {
				t.Errorf("the log holds %q, a dropped certificate's value", v)
			}
		}
	})
}
