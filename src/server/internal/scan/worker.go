package scan

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io/fs"
	"log/slog"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"outrider/internal/egress"
	"outrider/internal/finding"
	"outrider/internal/scanner/job"
)

// The errors the worker gives a run it ends itself, and a scan it fails.
const (
	reasonNoScanner     = "Outrider does not have this scanner"
	reasonNoLimits      = "Outrider has no deadline or rate for this scanner at this level and route"
	reasonClear         = "Outrider could not clear the scanner's job directory"
	reasonSubmit        = "Outrider could not hand the job to the scanner"
	reasonFindings      = "Outrider could not read the scanner's findings"
	reasonScope         = "Outrider could not publish the scan's scope to egress"
	reasonOtherScope    = "Outrider could not clear the scope of the other route's egress"
	reasonTorNotReady   = "Tor was not ready when the scan was to start"
	reasonNoneCompleted = "no scanner completed its run"
	// reasonTorDown fails a running Tor scan whose Tor stayed not ready for
	// torDownLimit, its network down among the ways, and names that limit.
	reasonTorDown = "Tor was not ready, or reported its network down, for 2 minutes, so the scan stopped."
	// reasonProbe fails a Tor scan whose start probe egress could not answer
	// within the probe wait.
	reasonProbe = "Outrider could not probe the site through Tor"
	// reasonBlockedAtStart fails a Tor scan whose every start URL its start
	// probe found blocked, the site answering at least one, and is its
	// blocked reason too.
	reasonBlockedAtStart = "Blocked through Tor: the site challenged or refused Tor"
	// reasonNoAnswerAtStart fails a Tor scan none of whose start URLs
	// answered its start probe through Tor, and is its blocked reason too: a
	// site that drops Tor's connections, or a Tor that reaches nothing.
	reasonNoAnswerAtStart = "No start URL answered through Tor"
)

// torDownLimit is how long a running Tor scan's Tor may stay not ready, at
// every ask (watchTor), before the scan fails with reasonTorDown. A Tor that
// stopped leaves every request of the scan failing, and the scanners keep
// failing at their rate until their deadlines, 6 hours through Tor, holding
// the queue.
const torDownLimit = 2 * time.Minute

var (
	// errVanished means the scan was deleted with its site while it ran
	// (R36). It is no failure of the worker's: the scan's jobs stop and the
	// worker moves on.
	errVanished = errors.New("the scan was deleted while it ran")
	// errStopping means the worker's context ended while the scan ran.
	errStopping = errors.New("the worker is stopping")
	// errTorNotReady is the cause of a Tor scan that failed because Tor was
	// not ready, or could not be asked, when it was to start.
	errTorNotReady = errors.New("tor was not ready")
	// errTorDown is the cause of a running Tor scan that failed because Tor
	// stayed not ready for torDownLimit.
	errTorDown = errors.New("tor stayed not ready mid-scan")
	// errBlockedAtStart is the cause of a Tor scan whose every start URL was
	// blocked at its start probe.
	errBlockedAtStart = errors.New("the start probe found every start URL blocked through Tor")
	// errNoAnswerAtStart is the cause of a direct scan none of whose start
	// URLs answered its start probe.
	errNoAnswerAtStart = errors.New("no start URL answered the start probe")
)

// failure ends the scan at once, failed with reason, the owner's account of
// what went wrong. err is the cause, for the log.
type failure struct {
	reason string
	err    error
}

func (f *failure) Error() string {
	return f.reason + ": " + f.err.Error()
}

func (f *failure) Unwrap() error {
	return f.err
}

// runStates maps the state a runner ends a job in to the run's.
var runStates = map[job.State]RunState{
	job.Completed: RunCompleted,
	job.Failed:    RunFailed,
	job.Cancelled: RunCancelled,
	job.TimedOut:  RunTimedOut,
}

// running is the scan the worker runs, and its jobs.
type running struct {
	scan  Scan
	tasks []*task
	// cancelled is set once the owner asked to stop the scan.
	cancelled bool
	// isolation is a Tor scan's isolation nonce, the one its scope carries,
	// and empty for a direct scan and for a Tor scan that Tor was not ready
	// for. It lives here and in the scope alone: never logged, stored or
	// shown.
	isolation string
	// exitErr is the text of the last failed read or store of a Tor scan's
	// exits, empty once one works.
	exitErr string
	// torDown is when the first of an unbroken run of watchTor's asks found
	// Tor not ready, and zero while Tor is ready.
	torDown time.Time
	// blocked are the parts of the scan's blocked reason found so far, in
	// the order found.
	blocked []string
	// redirects are the start URLs' redirects out of the scan's scope the
	// start probe found, as the refusals that cut the scan's coverage.
	redirects []Refused
	// walled is set once a probe found a start URL answering with a wall's
	// status, blocked or not.
	walled bool
}

// task is one scanner's job in the running scan, as the worker follows it.
// It holds no session: the job does, in its directory.
type task struct {
	// scanner is nil for a run that failed before its job was handed over.
	scanner Scanner
	// run is the run as the worker last recorded it.
	run      Run
	jobID    string
	deadline time.Time
	// last is the job's status as the worker last read it, and changed when
	// the worker saw it change, or handed over the job.
	last       job.Status
	changed    time.Time
	cancelSent bool
	// readErr is the text of the last failed read of the job's status, empty
	// once a read works.
	readErr string
	// answers counts the answers the scanner got, as its final status gave
	// them, and is nil when it gave none or gave counts that cannot be.
	answers *job.Answers
}

// open reports whether the task's run has yet to end.
func (t *task) open() bool {
	return !t.run.State.terminal()
}

// Run is the worker. Until ctx ends it runs the queued scans, one at a time
// and oldest first, each to its end, and acts on the owner's cancels. It
// returns nil once ctx ends. A scan running then is abandoned: every scope
// and job directory is cleared, which stops its jobs, and the store keeps it
// running for Recover to fail at the next start.
func (s *Service) Run(ctx context.Context) error {
	tick := time.NewTicker(s.cfg.Poll)
	defer tick.Stop()
	for ctx.Err() == nil {
		// Scan ids start at 1, so no scan is current here.
		s.settleCancels(ctx, 0)
		if s.runNext(ctx) {
			continue
		}
		select {
		case <-ctx.Done():
		case <-s.wake:
		case <-tick.C:
		}
	}
	return nil
}

// settleCancels acts on the owner's cancels. It reports whether current, the
// scan the worker runs, is among them, for the worker to stop its jobs. Every
// other scan named is queued, since only the worker starts scans, and it ends
// here, cancelled, with no job written.
func (s *Service) settleCancels(ctx context.Context, current int64) (stopCurrent bool) {
	for _, id := range s.takeCancels() {
		if id == current {
			stopCurrent = true
			continue
		}
		if !s.endQueued(ctx, id, Cancelled, "") {
			s.requestCancel(id)
		}
	}
	return stopCurrent
}

// endQueued ends a scan that never ran, with no job written, and forgets its
// session. It reports false when the store failed, for the worker to try
// again later. A scan that ended or vanished meanwhile needs nothing more.
func (s *Service) endQueued(ctx context.Context, id int64, st Status, errText string) bool {
	err := s.store.Finish(ctx, id, st, errText)
	switch {
	case errors.Is(err, ErrNotFound), errors.Is(err, ErrConflict):
		slog.InfoContext(ctx, "the scan has ended or gone already", "scan_id", id, "error", err)
	case err != nil:
		slog.ErrorContext(ctx, "cannot end a queued scan", "scan_id", id, "status", st.String(), "error", err)
		return false
	default:
		slog.InfoContext(ctx, "scan ended before it ran", "scan_id", id, "status", st.String(), "error", errText)
	}
	s.forget(id)
	return true
}

// runNext runs the oldest queued scan to its end. It reports false when it
// ran none: nothing is queued, the scan's session is still on its way from
// Start, or the store failed and the next poll tries again.
func (s *Service) runNext(ctx context.Context) bool {
	sc, ok, err := s.store.NextQueued(ctx)
	if err != nil {
		slog.ErrorContext(ctx, "cannot read the scan queue", "error", err)
		return false
	}
	if !ok {
		return false
	}
	var headers job.Headers
	if sc.HasSession {
		h, found, wait := s.sessionOf(sc.ID)
		switch {
		case wait:
			return false
		case !found:
			return s.endQueued(ctx, sc.ID, Failed, sessionLost)
		}
		headers = h
	}
	return s.run(ctx, sc, headers)
}

// run runs sc, the oldest queued scan, with its session headers, to its end.
// It reports false when the store could not mark it running, for the next
// poll to try again.
func (s *Service) run(ctx context.Context, sc Scan, headers job.Headers) bool {
	switch err := s.store.MarkRunning(ctx, sc.ID); {
	case errors.Is(err, ErrNotFound):
		s.forget(sc.ID)
		slog.WarnContext(ctx, "the scan was deleted before it ran", "scan_id", sc.ID)
		return true
	case err != nil:
		slog.ErrorContext(ctx, "cannot mark the scan running", "scan_id", sc.ID, "error", err)
		return false
	}
	r := &running{scan: sc}
	if s.takeCancel(sc.ID) {
		// The owner cancelled after this pass settled the cancels, and before
		// the scan was marked running. It ends with no job written.
		s.forget(sc.ID)
		r.cancelled = true
		s.finish(ctx, r, nil)
		return true
	}
	err := s.begin(ctx, r, headers)
	// The jobs hold the session now, and the service lets go of it.
	s.forget(sc.ID)
	if err == nil && !r.cancelled {
		err = s.supervise(ctx, r)
	}
	s.end(ctx, r, err)
	return true
}

// begin clears every other route's scope, then publishes the scan's on its
// route's lane, then probes the start URLs through that lane (startProbe),
// then, unless the owner cancelled meanwhile, hands each scanner its job,
// which names that lane's proxy. So the egress of the other route holds no
// scope and refuses everything the scan sends it. A cancel during the probe
// leaves r cancelled with no task, and the scan ends cancelled, even when the
// probe found a failure. A Tor scan
// first asks Tor again whether it is ready, since Tor can stop after Start
// asked, and fails before it clears, publishes or writes anything when it is
// not. A worker that stopped before that ask is errStopping, not Tor not
// ready. A Tor scope carries a fresh isolation nonce, which r keeps for the
// scan. A run whose job cannot be handed over fails at once, and the scan
// goes on with the others.
func (s *Service) begin(ctx context.Context, r *running, headers job.Headers) error {
	lane := s.lanes[r.scan.Route]
	scope := scopeOf(r.scan)
	if r.scan.Route == RouteTor {
		if ctx.Err() != nil {
			return errStopping
		}
		if !s.torReady(ctx, "scan_id", r.scan.ID) {
			return &failure{reason: reasonTorNotReady, err: errTorNotReady}
		}
		r.isolation = newIsolation()
		scope.Isolation = r.isolation
	}
	if err := s.clearLanes(r.scan.Route); err != nil {
		return &failure{reason: reasonOtherScope, err: err}
	}
	if err := lane.Scope.Publish(scope); err != nil {
		return &failure{reason: reasonScope, err: err}
	}
	slog.InfoContext(ctx, "scan started", "scan_id", r.scan.ID, "level", r.scan.Level.String(),
		"route", r.scan.Route.String(), "hosts", scope.Hosts, "ports", scope.Ports, "https_only", scope.HTTPSOnly,
		"allow_oob", scope.AllowOOB)
	err := s.startProbe(ctx, r)
	if _, failed := errors.AsType[*failure](err); err != nil && !failed {
		return err
	}
	if s.takeCancel(r.scan.ID) {
		// The owner cancelled while the probe ran, which takes up to
		// ProbeWait. No job is written, and the scan ends cancelled, over a
		// failure the probe found too, as a cancel a moment sooner would have.
		r.cancelled = true
		slog.InfoContext(ctx, "the scan was cancelled during its start probe, so no job is written", "scan_id", r.scan.ID)
		return nil
	}
	if err != nil {
		return err
	}
	r.tasks = make([]*task, 0, len(r.scan.Runs))
	for i := range r.scan.Runs {
		t := s.submit(ctx, r.scan, r.scan.Runs[i].Scanner, lane.Proxy, headers)
		r.tasks = append(r.tasks, t)
		if err := s.record(ctx, r.scan.ID, t); err != nil {
			return err
		}
	}
	return nil
}

// newIsolation is a fresh isolation nonce for a Tor scope: 16 random bytes in
// hex, which the Tor egress sends to Tor as the SOCKS user name, so no two
// scans share a circuit.
func newIsolation() string {
	b := make([]byte, 16)
	// crypto/rand.Read never returns an error: since Go 1.24 a failure to
	// read randomness crashes the program instead.
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// schemePorts are the ports a start URL's scheme implies when it names none.
var schemePorts = map[string]string{"http": "80", "https": "443"}

// scopeOf is what egress admits for sc (R5): its hosts, on 80, 443 and every
// port a start URL names. A scan with a session runs over HTTPS only, so its
// scope is HTTPS only and never admits 80, even where an https URL names it:
// a tunnel to port 80 could carry the session in clear text. An attack scan
// admits nuclei's out-of-band servers too. Its targets are each start URL's
// host and port, the scheme's port where the URL names none.
func scopeOf(sc Scan) egress.Scope {
	ports := []int{80, 443}
	targets := make([]string, 0, len(sc.URLs))
	for _, raw := range sc.URLs {
		// A start URL in site.ParseURL's form always parses, its scheme is
		// http or https, and its port, when it names one, is a number.
		u, err := url.Parse(raw)
		if err != nil {
			continue
		}
		port := cmp.Or(u.Port(), schemePorts[u.Scheme])
		targets = append(targets, net.JoinHostPort(finding.NormalizeHost(u.Hostname()), port))
		if n, err := strconv.Atoi(u.Port()); err == nil {
			ports = append(ports, n)
		}
	}
	slices.Sort(targets)
	if sc.HasSession {
		ports = slices.DeleteFunc(ports, func(p int) bool { return p == 80 })
	}
	slices.Sort(ports)
	return egress.Scope{
		ScanID:    sc.ID,
		Hosts:     sc.Hosts,
		Ports:     slices.Compact(ports),
		AllowOOB:  sc.Level == job.Attack,
		HTTPSOnly: sc.HasSession,
		Targets:   slices.Compact(targets),
	}
}

// submit hands the scanner its job of sc, through proxy, the scan's lane's,
// with the session in headers. It clears the directory first, so no file of
// an earlier job passes for this one's (R14). The deadline is the scanner's
// limits' JobDeadline for the scan's start URLs, from now (R41). The task it
// returns is running, or failed with the reason the job was not handed over.
func (s *Service) submit(ctx context.Context, sc Scan, name, proxy string, headers job.Headers) *task {
	failed := func(reason string, err error) *task {
		attrs := []any{"scan_id", sc.ID, "scanner", name, "reason", reason}
		if err != nil {
			attrs = append(attrs, "error", err)
		}
		slog.WarnContext(ctx, "cannot hand the scanner its job", attrs...)
		return &task{run: Run{Scanner: name, State: RunFailed, Error: reason}}
	}
	i := slices.IndexFunc(s.dirs, func(d dir) bool { return d.name == name })
	if i < 0 {
		return failed(reasonNoScanner, nil)
	}
	scanner := s.dirs[i].scanner
	lim := LimitsFor(name, sc.Level, sc.Route)
	if lim.Deadline <= 0 || lim.Rate.RequestsPerSecond <= 0 || lim.Rate.Concurrency <= 0 {
		return failed(reasonNoLimits, nil)
	}
	if s.cfg.TestRequestsPerSecond > 0 {
		lim.Rate.RequestsPerSecond = s.cfg.TestRequestsPerSecond
	}
	if err := scanner.Clear(); err != nil {
		return failed(reasonClear, err)
	}
	now := time.Now()
	j := job.Job{
		ID:       strconv.FormatInt(sc.ID, 10) + "-" + name,
		ScanID:   sc.ID,
		Scanner:  name,
		Level:    sc.Level,
		URLs:     sc.URLs,
		Headers:  headers,
		Proxy:    proxy,
		Tor:      sc.Route == RouteTor,
		Deadline: now.Add(lim.JobDeadline(len(sc.URLs))),
		Rate:     lim.Rate,
	}
	if err := scanner.Submit(j); err != nil {
		return failed(reasonSubmit, err)
	}
	slog.InfoContext(ctx, "job submitted", "scan_id", sc.ID, "scanner", name, "job_id", j.ID, "deadline", j.Deadline)
	return &task{
		scanner: scanner, run: Run{Scanner: name, State: RunRunning}, jobID: j.ID, deadline: j.Deadline, changed: now,
	}
}

// supervise follows the scan's jobs every Poll until each run has ended, and
// a Tor scan's exits and Tor's readiness (watchTor) every ExitSample. When the
// owner cancels the scan, each open job gets its cancel file, and the worker
// waits for the scanners to hand back what they found. It returns errStopping
// once ctx ends, errVanished when the scan was deleted, and a *failure that
// ends the scan at once.
func (s *Service) supervise(ctx context.Context, r *running) error {
	tick := time.NewTicker(s.cfg.Poll)
	defer tick.Stop()
	// A nil channel never delivers, so a direct scan never samples.
	var sample <-chan time.Time
	if r.scan.Route == RouteTor {
		exits := time.NewTicker(s.cfg.ExitSample)
		defer exits.Stop()
		sample = exits.C
	}
	for slices.ContainsFunc(r.tasks, (*task).open) {
		select {
		case <-ctx.Done():
			return errStopping
		case <-sample:
			s.sampleExits(ctx, r)
			if err := s.watchTor(ctx, r); err != nil {
				return err
			}
			continue
		case <-s.wake:
		case <-tick.C:
		}
		if s.settleCancels(ctx, r.scan.ID) && !r.cancelled {
			r.cancelled = true
			slog.InfoContext(ctx, "cancelling the scan's jobs", "scan_id", r.scan.ID)
		}
		now := time.Now()
		for _, t := range r.tasks {
			if !t.open() {
				continue
			}
			if r.cancelled {
				s.cancelJob(ctx, r.scan.ID, t)
			}
			if err := s.check(ctx, r.scan, t, now); err != nil {
				return err
			}
		}
	}
	return nil
}

// sampleExits reads the exits of the running Tor scan's circuits, by its
// nonce, and stores them. A failure is logged at warn once for each change of
// error, since the worker samples every ExitSample, and never stops the scan.
func (s *Service) sampleExits(ctx context.Context, r *running) {
	exits, err := s.tor.Exits(ctx, r.isolation)
	if err == nil {
		err = s.store.SaveExits(ctx, r.scan.ID, exits)
	}
	switch {
	case err == nil:
		r.exitErr = ""
		return
	case ctx.Err() != nil:
		// The worker stopped during the read, which is why it failed. The
		// end reads the exits once more under a context the stop does not
		// end.
		return
	}
	if msg := err.Error(); msg != r.exitErr {
		r.exitErr = msg
		slog.WarnContext(ctx, "cannot record the exits of the scan's circuits", "scan_id", r.scan.ID, "error", err)
	}
}

// watchTor asks Tor, at each exit sample of a running Tor scan, whether it is
// still ready, as begin asked before the scan's first job. Once every ask
// since the first that found Tor not ready has found it so for torDownLimit,
// the scan is a *failure with reasonTorDown, which ends it at once: its end
// clears the job directories, which stops every open job, and runs no end
// probe through the Tor that stopped. One ready answer starts the count
// again, so a single failed ask never ends a scan. A scan the owner cancelled
// is left to end cancelled, by a cancel the worker has not taken yet when the
// limit is reached too. A stop of the worker, before the ask or during it, is
// errStopping, never Tor not ready.
//
// The ask is torReady's, a control socket that cannot answer being Tor not
// ready, without its line per failed ask: an outage is logged once as it
// starts, with the first ask's error, and once as it ends, here when Tor is
// ready again and in end when the scan ends first.
func (s *Service) watchTor(ctx context.Context, r *running) error {
	if r.cancelled {
		return nil
	}
	if ctx.Err() != nil {
		return errStopping
	}
	ready, err := s.tor.Ready(ctx)
	if ctx.Err() != nil {
		return errStopping
	}
	now := time.Now()
	switch {
	case err == nil && ready:
		if !r.torDown.IsZero() {
			slog.InfoContext(ctx, "Tor is ready again", "scan_id", r.scan.ID, "down_for", now.Sub(r.torDown))
			r.torDown = time.Time{}
		}
		return nil
	case r.torDown.IsZero():
		r.torDown = now
		attrs := []any{"scan_id", r.scan.ID, "limit", torDownLimit}
		if err != nil {
			attrs = append(attrs, "error", err)
		}
		slog.WarnContext(ctx, "Tor is not ready mid-scan, and the scan fails if it stays so", attrs...)
		return nil
	case now.Sub(r.torDown) < torDownLimit:
		return nil
	}
	if s.takeCancel(r.scan.ID) {
		// The owner cancelled after the last poll settled the cancels, maybe
		// while this ask hung on the control socket. The cancel wins, as one
		// taken a moment sooner would have, and the next poll cancels the
		// jobs.
		r.cancelled = true
		slog.InfoContext(ctx, "cancelling the scan's jobs", "scan_id", r.scan.ID)
		return nil
	}
	return &failure{reason: reasonTorDown, err: errTorDown}
}

// cancelJob writes the cancel file of a job the owner's cancel has not yet
// reached. A write that fails is tried again at the next poll.
func (s *Service) cancelJob(ctx context.Context, id int64, t *task) {
	if t.cancelSent {
		return
	}
	if err := t.scanner.Cancel(); err != nil {
		slog.WarnContext(ctx, "cannot write the job's cancel file", "scan_id", id, "scanner", t.run.Scanner, "error", err)
		return
	}
	t.cancelSent = true
}

// check reads the job's status. A status of the job's own that the worker has
// not seen shows the job alive: its progress goes to the store, and a final
// one ends the run (R14). A job whose status has not changed for Stall, or
// that has not ended Grace past its deadline, is stopped. sc is the running
// scan.
func (s *Service) check(ctx context.Context, sc Scan, t *task, now time.Time) error {
	st, ok, err := t.scanner.Status()
	noteReadError(ctx, sc.ID, t, err)
	if err == nil && ok && st.JobID == t.jobID && changed(st, t.last) {
		t.last, t.changed = st, now
		if st.State.Terminal() {
			return s.settle(ctx, sc, t, st)
		}
		if err := s.progress(ctx, sc.ID, t, st); err != nil {
			return err
		}
	}
	switch {
	case !now.Before(t.deadline.Add(s.cfg.Grace)):
		return s.stop(ctx, sc.ID, t, RunTimedOut, "stopped "+span(s.cfg.Grace)+" past its deadline")
	case now.Sub(t.changed) >= s.cfg.Stall:
		return s.stop(ctx, sc.ID, t, RunFailed, "stopped after "+span(s.cfg.Stall)+" without progress")
	}
	return nil
}

// span writes d as the owner reads it beside a run: whole minutes as
// "4 min", anything else in whole seconds, as "90 s".
func span(d time.Duration) string {
	if d%time.Minute == 0 {
		return strconv.FormatInt(int64(d/time.Minute), 10) + " min"
	}
	return strconv.FormatInt(int64(d.Round(time.Second)/time.Second), 10) + " s"
}

// noteReadError logs a failure to read the job's status once for each change
// of error, since the worker reads the status every Poll, and forgets the
// error after a read that works. err is the read's result.
func noteReadError(ctx context.Context, id int64, t *task, err error) {
	if err == nil {
		t.readErr = ""
		return
	}
	if msg := err.Error(); msg != t.readErr {
		t.readErr = msg
		slog.WarnContext(ctx, "cannot read the scanner's status", "scan_id", id, "scanner", t.run.Scanner, "error", err)
	}
}

// changed reports whether st differs from last, the job's status as the
// worker read it before. A runner stamps each status it writes, so a live
// runner's status changes every heartbeat.
func changed(st, last job.Status) bool {
	return !st.UpdatedAt.Equal(last.UpdatedAt) || st.State != last.State || st.Phase != last.Phase ||
		st.Version != last.Version || st.Error != last.Error
}

// progress records a running job's phase and version when either changed. A
// status without a version keeps the one recorded.
func (s *Service) progress(ctx context.Context, id int64, t *task, st job.Status) error {
	version := cmp.Or(st.Version, t.run.Version)
	if st.Phase == t.run.Phase && version == t.run.Version {
		return nil
	}
	t.run.Phase, t.run.Version = st.Phase, version
	return s.record(ctx, id, t)
}

// settle ends the run the scanner ended, as the scanner reported it, and
// stores the run's findings on the hosts of sc, the running scan, in one Save
// (R38), the partial findings of a run that did not complete too. It keeps the
// answers the final status counts, for the scan's end to judge, and stores the
// certificates of a run that completed (saveCertificates). A completed run
// whose findings cannot be read fails. A Save that fails ends the scan, and
// the scan's end tells a failure from a scan that vanished.
func (s *Service) settle(ctx context.Context, sc Scan, t *task, st job.Status) error {
	id := sc.ID
	t.run.State = runStates[st.State]
	t.run.Phase, t.run.Version, t.run.Error = st.Phase, cmp.Or(st.Version, t.run.Version), st.Error
	t.answers = answersOf(ctx, id, t.run.Scanner, st)
	found, err := t.scanner.Findings()
	switch {
	case err == nil:
		var dropped int
		if found, dropped = onHosts(found, sc.Hosts); dropped > 0 {
			slog.WarnContext(ctx, "dropped findings on hosts outside the scan", "scan_id", id, "scanner", t.run.Scanner,
				"dropped", dropped)
		}
		if err := s.findings.Save(ctx, id, found); err != nil {
			return &failure{reason: "Outrider could not store the findings of " + t.run.Scanner, err: err}
		}
	case t.run.State == RunCompleted:
		slog.WarnContext(ctx, "cannot read the findings of a completed run", "scan_id", id, "scanner", t.run.Scanner,
			"error", err)
		t.run.State, t.run.Error = RunFailed, reasonFindings
	case !errors.Is(err, fs.ErrNotExist):
		// A run that did not complete may have left none, which is no error.
		slog.WarnContext(ctx, "cannot read the findings of a run", "scan_id", id, "scanner", t.run.Scanner, "error", err)
	}
	if t.run.State == RunCompleted {
		if err := s.saveCertificates(ctx, sc, t, st); err != nil {
			return err
		}
	}
	slog.InfoContext(ctx, "run ended", "scan_id", id, "scanner", t.run.Scanner, "state", t.run.State.String(),
		"findings", len(found), "error", t.run.Error)
	return s.record(ctx, id, t)
}

// onHosts returns found less each finding on a host that is not one of hosts,
// the scan's, and how many it left out. Egress lets the scanners reach no
// other host and writes no page a scanner could read as one, so such a
// finding is one a scanner made of a host it never reached. nuclei's
// out-of-band findings name the target they were sent to, so none of those is
// left out.
func onHosts(found []finding.Finding, hosts []string) (kept []finding.Finding, dropped int) {
	kept = make([]finding.Finding, 0, len(found))
	for i := range found {
		if slices.Contains(hosts, finding.NormalizeHost(found[i].Host)) {
			kept = append(kept, found[i])
		}
	}
	return kept, len(found) - len(kept)
}

// saveCertificates stores the certificates st, the final status of t's run,
// says the site served on sc's targets. settle calls it for a completed run
// alone: one that did not complete may have reached only some of a host's
// certificates, which would read as a change. status.json is the scanner's
// own, so a certificate whose fingerprint is not 64 lowercase hex characters,
// or whose host and port are not one of sc's targets, the host compared as
// onHosts compares a finding's, is dropped, and the drop is logged at warn
// with the job and a count, never a value. A Save that fails ends the scan,
// whose certificate check would otherwise miss what the run saw.
func (s *Service) saveCertificates(ctx context.Context, sc Scan, t *task, st job.Status) error {
	if st.Observed == nil || len(st.Observed.Certificates) == 0 {
		return nil
	}
	targets := scopeOf(sc).Targets
	kept := make([]job.Certificate, 0, len(st.Observed.Certificates))
	for _, c := range st.Observed.Certificates {
		c.Host = finding.NormalizeHost(c.Host)
		fingerprint := len(c.SHA256) == 64 && strings.Trim(c.SHA256, "0123456789abcdef") == ""
		if fingerprint && slices.Contains(targets, net.JoinHostPort(c.Host, strconv.Itoa(c.Port))) {
			kept = append(kept, c)
		}
	}
	if dropped := len(st.Observed.Certificates) - len(kept); dropped > 0 {
		slog.WarnContext(ctx, "dropped certificates that are not SHA-256 fingerprints on the scan's targets",
			"scan_id", sc.ID, "scanner", t.run.Scanner, "job_id", t.jobID, "dropped", dropped)
	}
	if err := s.store.SaveCertificates(ctx, sc.ID, kept); err != nil {
		return &failure{reason: "Outrider could not store the certificates " + t.run.Scanner + " saw", err: err}
	}
	return nil
}

// stop ends a job its scanner did not end: it writes the job's cancel file
// and records the run in state with reason. The scan's end clears the job
// directory, which stops a runner that ignores the cancel.
func (s *Service) stop(ctx context.Context, id int64, t *task, state RunState, reason string) error {
	slog.WarnContext(ctx, "stopping a job", "scan_id", id, "scanner", t.run.Scanner, "state", state.String(),
		"reason", reason)
	if err := t.scanner.Cancel(); err != nil {
		slog.WarnContext(ctx, "cannot write the job's cancel file", "scan_id", id, "scanner", t.run.Scanner, "error", err)
	}
	t.run.State, t.run.Error = state, reason
	return s.record(ctx, id, t)
}

// record writes the run to the store as the worker knows it. A scan deleted
// meanwhile is errVanished. Any other failure is logged and passed over,
// since Finish ends every run the store still holds open.
func (s *Service) record(ctx context.Context, id int64, t *task) error {
	err := s.store.UpdateRun(ctx, id, t.run)
	switch {
	case errors.Is(err, ErrNotFound):
		return errVanished
	case err != nil:
		slog.WarnContext(ctx, "cannot record the run", "scan_id", id, "scanner", t.run.Scanner,
			"state", t.run.State.String(), "error", err)
	}
	return nil
}

// end ends the scan, whatever stopped it, cause being nil when every run
// ended. In order: a Tor scan whose runs all ended on their own, not
// cancelled, has its start URLs probed again (endProbe), and ends cancelled
// if the owner cancelled meanwhile, the refusals the scan's egress logged
// are saved while its scope still names the scan (R11), every lane's scope
// is cleared, so both egresses refuse everything, every job directory is
// cleared, which also stops a job still open, a Tor scan ends its use of Tor
// (endTor), and the scan's end is recorded. A scan that vanished (R36) gets
// the cleanup and no record. When ctx has ended, before or during the end
// probe, the cleanup is all, and the store keeps the scan running for
// Recover.
func (s *Service) end(ctx context.Context, r *running, cause error) {
	id := r.scan.ID
	vanished, stopping := errors.Is(cause, errVanished), errors.Is(cause, errStopping)
	if cause == nil && !r.cancelled && r.scan.Route == RouteTor {
		s.endProbe(ctx, r)
		stopping = ctx.Err() != nil
		// A cancel that came while the end probe ran ends the scan
		// cancelled, as one that came a moment sooner would have.
		r.cancelled = s.takeCancel(id)
	}
	if !vanished && !stopping {
		vanished = s.saveRefusals(ctx, r)
	}
	if err := s.clearLanes(0); err != nil {
		slog.ErrorContext(ctx, "cannot clear the scopes", "scan_id", id, "error", err)
	}
	for _, d := range s.dirs {
		if err := d.scanner.Clear(); err != nil {
			slog.ErrorContext(ctx, "cannot clear the job directory", "scan_id", id, "scanner", d.name, "error", err)
		}
	}
	if r.scan.Route == RouteTor {
		// watchTor asked until the end only for a scan neither cancelled nor
		// abandoned at the worker's stop. For those Tor's state at the end is
		// unknown, so they log no outage's end.
		if !r.torDown.IsZero() && !r.cancelled && !stopping {
			slog.WarnContext(ctx, "Tor was still not ready when the scan ended", "scan_id", id,
				"down_for", time.Since(r.torDown))
		}
		s.endTor(ctx, r, vanished)
	}
	switch {
	case stopping:
		slog.WarnContext(ctx, "the worker stopped mid-scan, Recover fails the scan at the next start", "scan_id", id)
	case vanished:
		slog.WarnContext(ctx, "the scan was deleted while it ran", "scan_id", id)
	default:
		s.finish(ctx, r, cause)
	}
}

// endTor ends a Tor scan's use of Tor once its scope is cleared: it reads the
// exits of the scan's circuits once more, unless the scan vanished or Tor was
// not ready for it, so it has no nonce, then asks Tor for new circuits, which
// also clears Tor's DNS cache, so the next scan meets nothing of this one's.
// Both run under a context the worker's stop does not end, so a scan
// abandoned at the stop gets them too, each bounded by the Tor client's own
// timeout.
func (s *Service) endTor(ctx context.Context, r *running, vanished bool) {
	ctx = context.WithoutCancel(ctx)
	if r.isolation != "" && !vanished {
		s.sampleExits(ctx, r)
	}
	if err := s.tor.NewIdentity(ctx); err != nil {
		slog.WarnContext(ctx, "cannot ask Tor for new circuits", "scan_id", r.scan.ID, "error", err)
	}
}

// saveRefusals stores what the egress of the scan's route refused during it,
// with the start URLs' redirects out of its scope, which the start stored too
// unless the store failed then, and reports whether the scan has vanished. A
// failure to read or store them is logged, and the scan ends without what
// failed.
func (s *Service) saveRefusals(ctx context.Context, r *running) (vanished bool) {
	id := r.scan.ID
	refused := slices.Clone(r.redirects)
	logged, err := s.lanes[r.scan.Route].Scope.Refusals(id)
	if err != nil {
		slog.ErrorContext(ctx, "cannot read the scan's refusals", "scan_id", id, "error", err)
	}
	refused = append(refused, refusedOf(logged)...)
	err = s.store.SaveRefusals(ctx, id, refused)
	switch {
	case errors.Is(err, ErrNotFound):
		return true
	case err != nil:
		slog.ErrorContext(ctx, "cannot store the scan's refusals", "scan_id", id, "error", err)
	}
	return false
}

// finish records the scan's end as outcome gives it, after its blocked
// reason when it has one: what the probes found, then each run whose answers
// were mostly walls or that got no answer to most of its requests
// (shareParts). A store that fails is tried again every
// Poll, the blocked reason with the end, since the next scan must not start
// while this one still reads as running, and a scan must never end without
// the reason that says it was blocked. Once ctx ends, Recover fails the scan
// at the next start, the reason it holds by then kept.
func (s *Service) finish(ctx context.Context, r *running, cause error) {
	id := r.scan.ID
	st, errText := r.outcome(cause)
	blocked := strings.Join(slices.Concat(r.blocked, r.shareParts()), " ")
	tick := time.NewTicker(s.cfg.Poll)
	defer tick.Stop()
	for {
		err := s.recordEnd(ctx, id, blocked, st, errText)
		switch {
		case err == nil && cause != nil:
			slog.ErrorContext(ctx, "scan failed", "scan_id", id, "reason", errText, "blocked", blocked, "error", cause)
			return
		case err == nil:
			slog.InfoContext(ctx, "scan ended", "scan_id", id, "status", st.String(), "error", errText, "blocked", blocked)
			return
		case errors.Is(err, ErrNotFound):
			slog.WarnContext(ctx, "the scan was deleted while it ran", "scan_id", id)
			return
		case errors.Is(err, ErrConflict):
			slog.ErrorContext(ctx, "the scan had ended already", "scan_id", id, "status", st.String(), "error", err)
			return
		}
		slog.ErrorContext(ctx, "cannot record the scan's end, trying again", "scan_id", id, "status", st.String(),
			"error", err)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// recordEnd records blocked as why the scan reads as blocked, unless it is
// empty, then the scan's end in st with errText.
func (s *Service) recordEnd(ctx context.Context, id int64, blocked string, st Status, errText string) error {
	if blocked != "" {
		if err := s.store.SetBlocked(ctx, id, blocked); err != nil {
			return err
		}
	}
	return s.store.Finish(ctx, id, st, errText)
}

// outcome is how the scan ends: failed with the reason of a failure that
// stopped it, cancelled when the owner cancelled it, completed when a scanner
// completed its run, and failed when none did.
func (r *running) outcome(cause error) (Status, string) {
	if f, ok := errors.AsType[*failure](cause); ok {
		return Failed, f.reason
	}
	switch {
	case r.cancelled:
		return Cancelled, ""
	case slices.ContainsFunc(r.tasks, func(t *task) bool { return t.run.State == RunCompleted }):
		return Completed, ""
	}
	return Failed, reasonNoneCompleted
}
