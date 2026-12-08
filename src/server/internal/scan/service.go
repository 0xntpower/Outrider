package scan

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"outrider/internal/egress"
	"outrider/internal/finding"
	"outrider/internal/platform/torcontrol"
	"outrider/internal/scanner/job"
	"outrider/internal/site"
)

// Sites gives the service the site a scan starts from. site.Store implements
// it, and cmd/outrider wires it in (HRA 5.2).
type Sites interface {
	Get(ctx context.Context, id int64) (site.Site, error)
}

// Findings stores what the scanners found, and gives the scan's findings and
// its site's dismissals back for the findings view. finding.Store implements
// it. The worker hands each run's findings to Save in one call (see
// finding.Store.Save).
type Findings interface {
	Save(ctx context.Context, scanID int64, found []finding.Finding) error
	ForScan(ctx context.Context, scanID int64) ([]finding.Stored, error)
	Dismissals(ctx context.Context, siteID int64) (map[string]finding.Dismissal, error)
}

// Scanner is one scanner's job directory, as the worker drives it. job.Dir
// implements it. Its calls take no context, since the os package cannot
// cancel file operations.
type Scanner interface {
	Submit(j job.Job) error
	Status() (job.Status, bool, error)
	Findings() ([]finding.Finding, error)
	Cancel() error
	Clear() error
}

// Scope publishes the running scan's scope to one route's egress and reads
// back what that egress refused. egress.ScopeFile implements it.
type Scope interface {
	Publish(s egress.Scope) error
	Clear() error
	Refusals(scanID int64) ([]egress.Refusal, error)
}

// Prober fetches a scan's start URLs through its lane's egress and says which
// the site blocked. egress.ProbeFile implements it, and cmd/outrider wires it
// in (HRA 5.2). The worker alone calls it, one probe at a time, and bounds
// each call with Config.ProbeWait.
type Prober interface {
	Probe(ctx context.Context, scanID int64, round egress.ProbeRound, urls []string) ([]egress.ProbeResult, error)
}

// Tor is the Tor client's control socket. Start and the worker ask it whether
// Tor is ready, bootstrapped and seeing its network live, before a Tor scan
// starts, and the worker asks again while one runs. The worker reads from it
// the exits of a running Tor scan's circuits, by the scan's nonce, and asks it
// for new circuits at the scan's end. A direct scan never calls
// it. torcontrol.Client implements it, and cmd/outrider wires it in
// (HRA 5.2). Each call ends within the implementation's own timeout, so the
// worker can make the end's calls under a context its stop does not end.
//
// Start and Readiness call Ready from request goroutines while the worker
// makes its own calls, so an implementation must be safe for concurrent use.
type Tor interface {
	Ready(ctx context.Context) (bool, error)
	NewIdentity(ctx context.Context) error
	Exits(ctx context.Context, isolation string) ([]torcontrol.Exit, error)
}

// Config sets how the worker drives the scanners. NewService refuses a Poll,
// Stall, Grace, ExitSample or ProbeWait that is not positive.
//
// Stall and Grace must outlast the longest a well-behaved runner writes no
// status, or the worker stops a job whose runner is still reporting in its
// own time, and the run loses the findings the runner was about to hand
// back. That silence is at most about 2 min 40 s: one heartbeat (heartbeat,
// 5 s, in cmd/outrider-runner), then, once the runner stops the tool at a
// cancel or at the deadline, the tool's grace after SIGTERM (stopGrace,
// 30 s, in cmd/outrider-runner), the wait for its output to close
// (outputDrain, 5 s, in scanner/runner) and the read of its findings
// (findingsTimeout, 2 min, in scanner/runner). A runner past its deadline
// reports within the same window. 4 min each leaves room above it.
type Config struct {
	// Poll is how often the worker looks at the queue, and at the running
	// scan's jobs.
	Poll time.Duration // 1 s
	// Stall is how long a job's status may stay unchanged before the worker
	// takes its scanner as stuck, stops the job and fails the run.
	Stall time.Duration // 4 min
	// Grace is how long past a job's deadline the worker waits for the
	// scanner to end the job before it stops the job itself and records the
	// run timed out.
	Grace time.Duration // 4 min
	// ExitSample is how often the worker reads the exits of a running Tor
	// scan's circuits and asks Tor whether it is still ready (watchTor).
	ExitSample time.Duration // 15 s
	// ProbeWait is how long the worker waits for a probe of the start URLs,
	// at a scan's start and at a Tor scan's end. Egress probes four URLs at
	// a time, each in at most two attempts of 45 s, 3 s apart in a direct
	// scan, so a site's 20 start URLs take at most 7.75 min.
	ProbeWait time.Duration // 10 min
	// TestRequestsPerSecond, when above zero, replaces the requests a second
	// of every job's rate (concurrency stays). Only the test stacks make.py
	// generates set it: the rate that keeps a real site comfortable makes a
	// scan of the local test target take 13 minutes, nearly all of it
	// nuclei waiting on the limiter.
	TestRequestsPerSecond int
}

// validate names every duration of c that is not positive, and a test rate
// outside 0 to 1000.
func (c Config) validate() error {
	durations := []struct {
		name string
		d    time.Duration
	}{{"Poll", c.Poll}, {"Stall", c.Stall}, {"Grace", c.Grace}, {"ExitSample", c.ExitSample}, {"ProbeWait", c.ProbeWait}}
	var errs []error
	for _, v := range durations {
		if v.d <= 0 {
			errs = append(errs, fmt.Errorf("the scan worker's %s is %v, and must be positive", v.name, v.d))
		}
	}
	// ZAP reads a rate above 1000 a second as no limit at all (limits.go).
	if c.TestRequestsPerSecond < 0 || c.TestRequestsPerSecond > 1000 {
		errs = append(errs, fmt.Errorf("the scan worker's TestRequestsPerSecond is %d, and must be 0 to 1000", c.TestRequestsPerSecond))
	}
	return errors.Join(errs...)
}

// ErrInvalid matches the error Start returns for a request it refuses before
// it queues anything. That error's message alone says what is wrong and how
// to fix it, in words fit to show the owner.
var ErrInvalid = errors.New("the scan request is not valid")

// invalid is a refusal of Start's. Its text is the message for the owner.
type invalid string

func (e invalid) Error() string {
	return string(e)
}

// Is makes every invalid match ErrInvalid.
func (invalid) Is(target error) bool {
	return target == ErrInvalid
}

// torNotReady is Start's refusal of a Tor scan while Tor is not ready, which
// is also while it reports its network down, or its control socket cannot
// answer.
const torNotReady invalid = "Tor is not ready, or reports its network down, so a scan through it cannot start. " +
	"Try again in a few minutes, or scan directly."

// The refusals of Cancel and Delete, fit to show the owner. A scan that has
// ended needs nothing more, and one that has not must end before it goes.
const (
	cancelEnded  conflict = "This scan has already ended."
	deleteActive conflict = "Cancel the scan and wait for it to end before deleting it."
)

// conflict is a request the scan's state refuses. Its text is the message for
// the owner, and it matches ErrConflict.
type conflict string

func (e conflict) Error() string {
	return string(e)
}

// Is makes every conflict match ErrConflict.
func (conflict) Is(target error) bool {
	return target == ErrConflict
}

// dir is one scanner's job directory, by the scanner's name.
type dir struct {
	name    string
	scanner Scanner
}

// Service starts and cancels scans, and Run is its worker, which runs the
// queued scans one at a time, oldest first: it publishes the scan's scope,
// hands each scanner its job, follows the jobs to their end, stores what they
// found, and ends the scan.
//
// A session lives in the service's memory only, from Start until the worker
// has written the scan's jobs, and never reaches the store or a log. The
// runner removes job.json, the one file that holds it, when the job ends.
//
// A Tor scan starts only while Tor is ready, bootstrapped and seeing its
// network live, which Start and the worker each ask. While it runs the worker
// stores the exits of its circuits, and fails it once Tor has stayed not ready
// for torDownLimit, and its end asks Tor for new circuits.
//
// A scan the site blocked never reads as clean. The worker probes a Tor
// scan's start URLs through Tor before any job and as the scan ends
// (startProbe, endProbe), reads each run's share of walls among its answers,
// and of requests that got no answer, on either route (shareParts), and
// records what it finds as the scan's blocked reason.
//
// Safe for concurrent use. Recover runs once before Run, and Run once.
type Service struct {
	store    *Store
	sites    Sites
	findings Findings
	// dirs are the scanners' job directories, sorted by name, the order a
	// scan's runs take.
	dirs []dir
	// lanes hold a lane for every route.
	lanes map[Route]Lane
	// tor is Tor's control socket, which only Tor scans use.
	tor Tor
	cfg Config
	// wake tells the worker that Start queued a scan or Cancel asked for one
	// to stop. It holds one signal, and a signal already pending covers the
	// next.
	wake chan struct{}

	mu sync.Mutex
	// sessions are the sessions of queued scans, by scan id.
	sessions map[int64]job.Headers
	// starting counts the Starts between queuing a scan with a session and
	// putting its session in sessions. While it is above zero, a queued
	// session scan whose session is missing may be one of theirs.
	starting int
	// cancels are the scans the owner asked to stop, for the worker to act
	// on, so that only the worker ends a scan it may be starting.
	cancels map[int64]struct{}
	// readyErr is the text of the last failure of Readiness to ask Tor,
	// empty once an ask works.
	readyErr string
}

// NewService returns the service of the scans in store. scanners are the job
// directories by scanner name, and every scan runs all of them. lanes are
// the egresses by route: a scan's scope goes to its route's lane, its probes
// to that lane's prober, and its jobs name that lane's proxy. tor is Tor's
// control socket, which only Tor scans use. A Config with a duration that is
// not positive, a route without a lane, a lane without a scope, a prober or a
// proxy, or no tor is an error naming each, so the server fails at its start
// rather than with a worker that cannot run.
func NewService(store *Store, sites Sites, findings Findings, scanners map[string]Scanner, lanes map[Route]Lane, tor Tor, cfg Config) (*Service, error) {
	var noTor error
	if tor == nil {
		noTor = errors.New("the scan service has no Tor control client")
	}
	if err := errors.Join(cfg.validate(), checkLanes(lanes), noTor); err != nil {
		return nil, err
	}
	dirs := make([]dir, 0, len(scanners))
	for name, sc := range scanners {
		dirs = append(dirs, dir{name: name, scanner: sc})
	}
	slices.SortFunc(dirs, func(a, b dir) int { return cmp.Compare(a.name, b.name) })
	return &Service{
		store:    store,
		sites:    sites,
		findings: findings,
		dirs:     dirs,
		lanes:    maps.Clone(lanes),
		tor:      tor,
		cfg:      cfg,
		wake:     make(chan struct{}, 1),
		sessions: make(map[int64]job.Headers),
		cancels:  make(map[int64]struct{}),
	}, nil
}

// Start queues a scan of the site at level on route, by every scanner, and
// wakes the worker. An attack scan needs confirmAttack. headers is the
// session, empty for none: it must pass job.ValidateHeaders, every start URL
// of the site must be https, so the session never crosses the wire in clear
// text, and none may be on a logout path, which feroxbuster and nuclei's own
// run would request with the session, ending it, while the other steps leave
// out everything under it (checkLogout). A Tor scan takes no session, needs
// start URLs whose hosts are names, since Tor refuses an address, and needs
// Tor to be ready. A request that fails any of these is an error matching
// ErrInvalid, and nothing is queued. A site that does not exist is the Sites
// error, which site.Store gives as site.ErrNotFound.
func (s *Service) Start(ctx context.Context, siteID int64, level job.Level, route Route, confirmAttack bool, headers job.Headers) (Scan, error) {
	if err := checkRequest(level, route, confirmAttack, headers); err != nil {
		return Scan{}, err
	}
	st, err := s.sites.Get(ctx, siteID)
	if err != nil {
		return Scan{}, fmt.Errorf("start a scan of site %d: %w", siteID, err)
	}
	if err := checkSite(st.URLs, route, len(headers) > 0); err != nil {
		return Scan{}, err
	}
	if route == RouteTor && !s.torReady(ctx, "site_id", siteID) {
		return Scan{}, torNotReady
	}
	sc, err := s.enqueue(ctx, st, level, route, slices.Clone(headers))
	if err != nil {
		return Scan{}, fmt.Errorf("start a scan of site %d: %w", siteID, err)
	}
	s.wakeWorker()
	slog.InfoContext(ctx, "scan queued", "scan_id", sc.ID, "site_id", siteID, "level", level.String(),
		"route", route.String(), "has_session", sc.HasSession)
	return sc, nil
}

// Readiness is what GET /api/v1/status answers: Outrider's version, and
// whether Tor is ready, so that a Tor scan can start.
type Readiness struct {
	Version  string `json:"version"`
	TorReady bool   `json:"tor_ready"`
}

// Readiness answers Outrider's version, version, and whether Tor is ready. It
// never fails: a control socket that cannot answer is Tor not ready, logged
// at warn once for each change of error, since the UI polls the status route.
func (s *Service) Readiness(ctx context.Context, version string) Readiness {
	ready, err := s.tor.Ready(ctx)
	s.noteReadyError(ctx, err)
	return Readiness{Version: version, TorReady: err == nil && ready}
}

// noteReadyError logs err, Readiness's failure to ask Tor, when its text
// differs from the last one's, and forgets the last one when err is nil.
func (s *Service) noteReadyError(ctx context.Context, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err == nil {
		s.readyErr = ""
		return
	}
	if msg := err.Error(); msg != s.readyErr {
		s.readyErr = msg
		slog.WarnContext(ctx, "cannot ask Tor whether it is ready", "error", err)
	}
}

// torReady reports whether Tor is ready. A control socket that cannot answer
// is Tor not ready, and its error is logged at warn with attrs.
func (s *Service) torReady(ctx context.Context, attrs ...any) bool {
	ready, err := s.tor.Ready(ctx)
	if err != nil {
		slog.WarnContext(ctx, "cannot ask Tor whether it is ready", append(attrs, "error", err)...)
		return false
	}
	return ready
}

// checkRequest checks what Start is asked for that needs no site.
func checkRequest(level job.Level, route Route, confirmAttack bool, headers job.Headers) error {
	switch {
	case level != job.Safe && level != job.Attack:
		return invalid("Choose the scan's level, safe or attack.")
	case !route.valid():
		return invalid("Choose the scan's route, direct or tor.")
	case level == job.Attack && !confirmAttack:
		return invalid("An attack scan submits forms with attack payloads, which can send mail and create records " +
			"on the site. Confirm the attack to start it.")
	case route == RouteTor && len(headers) > 0:
		// Checked before the headers themselves, so a Tor scan never takes
		// one whatever it holds.
		return invalid("A scan through Tor takes no session. The scanners do not check certificates, so a Tor " +
			"exit could read it, and a session names your account. Start it without one, or directly.")
	}
	// ValidateHeaders names a header by its position and never quotes it.
	if err := job.ValidateHeaders(headers); err != nil {
		return invalid("Session " + err.Error() + ", or start the scan without a session.")
	}
	return nil
}

// checkSite checks the site's start URLs, urls, for a scan on route, with a
// session or without.
func checkSite(urls []string, route Route, session bool) error {
	if route == RouteTor {
		if err := checkHostNames(urls); err != nil {
			return err
		}
	}
	if !session {
		return nil
	}
	if err := checkHTTPS(urls); err != nil {
		return err
	}
	return checkLogout(urls)
}

// checkHostNames refuses a Tor scan of a site with start URLs whose hosts
// are IP addresses, naming each. Tor's SafeSocks refuses a connection that
// names an address in place of a host name, as one whose name was resolved
// before it reached Tor would. A stored start URL is in site.ParseURL's form,
// which spells an IP address in its canonical form.
func checkHostNames(urls []string) error {
	var addresses []string
	for _, raw := range urls {
		u, err := url.Parse(raw)
		if err != nil {
			// A stored start URL always parses, as site.ParseURL checked it.
			continue
		}
		if _, err := netip.ParseAddr(u.Hostname()); err == nil {
			addresses = append(addresses, raw)
		}
	}
	if len(addresses) == 0 {
		return nil
	}
	return invalid("A scan through Tor needs host names, and Tor refuses an address in place of a name. " +
		"These start URLs are IP addresses: " + strings.Join(addresses, ", ") + ". Use host names, or scan directly.")
}

// checkHTTPS refuses a session for a site with start URLs that are not https,
// naming each. A stored start URL is in site.ParseURL's form, whose scheme is
// lowercase.
func checkHTTPS(urls []string) error {
	var plain []string
	for _, u := range urls {
		if !strings.HasPrefix(u, "https://") {
			plain = append(plain, u)
		}
	}
	if len(plain) == 0 {
		return nil
	}
	return invalid("A scan with a session runs over HTTPS only, and the site has plain HTTP URLs: " +
		strings.Join(plain, ", ") + ". Change them to https, or start the scan without a session.")
}

// checkLogout refuses a session for a site with start URLs on a logout path,
// naming each: URLs whose text job.LogoutPath matches, or whose path and query
// it matches percent-decoded (job.LogsOut), as the site reads them. feroxbuster
// and nuclei's own run request a start URL itself, with the session, which a
// logout path may end. ZAP, the crawl and the key check and fuzzing keep a
// session job off a logout path, so they would leave out everything under it
// while the scan still read complete.
func checkLogout(urls []string) error {
	var out []string
	for _, raw := range urls {
		u, err := url.Parse(raw)
		if job.LogoutPath.MatchString(raw) || err == nil && job.LogsOut(u) {
			out = append(out, raw)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return invalid("A scan with a session never requests a URL with logout, logoff, signout or signoff, or a " +
		"variant such as log-out or sign_out, in a path segment or query value, percent-escaped or not, and the " +
		"site has start URLs with one: " + strings.Join(out, ", ") + ". Change them, or start the scan without a " +
		"session.")
}

// enqueue queues the scan, and holds a session scan's session for the
// worker. starting covers the gap between the two, so the worker never takes
// the session for lost while this Start still has it.
func (s *Service) enqueue(ctx context.Context, st site.Site, level job.Level, route Route, headers job.Headers) (Scan, error) {
	names := make([]string, 0, len(s.dirs))
	for _, d := range s.dirs {
		names = append(names, d.name)
	}
	if len(headers) == 0 {
		return s.store.Enqueue(ctx, st.ID, level, route, false, st.URLs, st.Hosts, names)
	}
	s.mu.Lock()
	s.starting++
	s.mu.Unlock()
	sc, err := s.store.Enqueue(ctx, st.ID, level, route, true, st.URLs, st.Hosts, names)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.starting--
	if err != nil {
		return Scan{}, err
	}
	s.sessions[sc.ID] = headers
	return sc, nil
}

// Cancel asks the worker to stop the scan. A queued scan ends cancelled
// without a job written. A running one has its jobs cancelled, and ends
// cancelled once its scanners have stopped and handed back what they found,
// which is why Cancel returns before the scan ends. A scan that has ended is
// an error matching ErrConflict whose message says so, and a missing one
// ErrNotFound.
func (s *Service) Cancel(ctx context.Context, id int64) error {
	sc, err := s.store.Get(ctx, id)
	if err != nil {
		return fmt.Errorf("cancel scan %d: %w", id, err)
	}
	if sc.Status.terminal() {
		return fmt.Errorf("cancel scan %d: %w", id, cancelEnded)
	}
	s.mu.Lock()
	s.cancels[id] = struct{}{}
	s.mu.Unlock()
	s.wakeWorker()
	slog.InfoContext(ctx, "scan cancel requested", "scan_id", id, "status", sc.Status.String())
	return nil
}

// List returns the site's scans with their runs, newest first, and an empty
// list for a site without scans. A site that does not exist is the Sites
// error, which site.Store gives as site.ErrNotFound.
func (s *Service) List(ctx context.Context, siteID int64) ([]Scan, error) {
	if _, err := s.sites.Get(ctx, siteID); err != nil {
		return nil, fmt.Errorf("list the scans of site %d: %w", siteID, err)
	}
	return s.store.ListForSite(ctx, siteID)
}

// Delete deletes a scan that has ended, with its runs, findings, refusals,
// exits and certificates. A queued or running scan is an error matching
// ErrConflict whose message tells the owner to cancel it first, and a missing
// one ErrNotFound.
func (s *Service) Delete(ctx context.Context, id int64) error {
	err := s.store.Delete(ctx, id)
	if errors.Is(err, ErrConflict) {
		return fmt.Errorf("delete scan %d: %w", id, deleteActive)
	}
	return err
}

// Recover settles what a restart left behind, and runs before Run, before
// the server answers. The store's Recover fails the scans the restart
// interrupted, every scanner's job directory is cleared, so each runner
// abandons the job it holds, and every lane's scope is cleared, so both
// egresses refuse everything until the next scan. The service forgets the
// session of each queued scan the store failed.
//
// A scope it cannot clear is an error, since that egress would keep admitting
// the interrupted scan's hosts. It still clears every other. A job directory
// it cannot clear is logged: the scanner side can leave one the server cannot
// empty, a restart would meet it again, and the scanner's runs fail with
// reasonClear until it clears.
func (s *Service) Recover(ctx context.Context) error {
	failed, err := s.store.Recover(ctx)
	if err != nil {
		return err
	}
	for _, id := range failed {
		s.forget(id)
		slog.WarnContext(ctx, "failed a queued scan whose session a restart lost", "scan_id", id)
	}
	for _, d := range s.dirs {
		if err := d.scanner.Clear(); err != nil {
			slog.ErrorContext(ctx, "cannot clear a job directory, its scanner's runs fail until it clears",
				"scanner", d.name, "error", err)
		}
	}
	if err := s.clearLanes(0); err != nil {
		return fmt.Errorf("recover the scan service: %w", err)
	}
	return nil
}

// checkLanes names every route lanes holds no lane for, every lane without a
// scope, a prober or a proxy, and the two lanes when they name one proxy,
// which would send one route's jobs to the other's egress.
func checkLanes(lanes map[Route]Lane) error {
	var errs []error
	for r := RouteDirect; r <= RouteTor; r++ {
		l, ok := lanes[r]
		switch {
		case !ok:
			errs = append(errs, fmt.Errorf("the scan service has no lane for the %v route", r))
		case l.Scope == nil:
			errs = append(errs, fmt.Errorf("the scan service's %v lane has no scope", r))
		case l.Probe == nil:
			errs = append(errs, fmt.Errorf("the scan service's %v lane has no prober", r))
		case l.Proxy == "":
			errs = append(errs, fmt.Errorf("the scan service's %v lane has no proxy", r))
		}
	}
	if direct, tor := lanes[RouteDirect].Proxy, lanes[RouteTor].Proxy; direct != "" && direct == tor {
		errs = append(errs, fmt.Errorf("the scan service's direct and tor lanes share the proxy %s", direct))
	}
	return errors.Join(errs...)
}

// clearLanes clears the scope of every lane but keep's, in route order, so
// each of their egresses refuses everything. keep 0 clears them all. A lane
// that fails does not stop the others, and the error names each.
func (s *Service) clearLanes(keep Route) error {
	var errs []error
	for r := RouteDirect; r <= RouteTor; r++ {
		if r == keep {
			continue
		}
		if err := s.lanes[r].Scope.Clear(); err != nil {
			errs = append(errs, fmt.Errorf("clear the %v scope: %w", r, err))
		}
	}
	return errors.Join(errs...)
}

// wakeWorker signals the worker, or leaves the signal already pending.
func (s *Service) wakeWorker() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// sessionOf returns the session held for the scan with id. wait is true when
// none is held yet but a Start may still be putting it in.
func (s *Service) sessionOf(id int64) (h job.Headers, ok, wait bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	h, ok = s.sessions[id]
	return h, ok, !ok && s.starting > 0
}

// forget drops the session held for the scan with id, if any.
func (s *Service) forget(id int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.sessions, id)
}

// takeCancels returns the scans the owner asked to stop since the last call,
// in id order.
func (s *Service) takeCancels() []int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	ids := slices.Sorted(maps.Keys(s.cancels))
	clear(s.cancels)
	return ids
}

// takeCancel reports whether the owner asked to stop the scan with id, and
// takes the request when so.
func (s *Service) takeCancel(id int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.cancels[id]
	delete(s.cancels, id)
	return ok
}

// requestCancel puts back a cancel the worker could not act on yet.
func (s *Service) requestCancel(id int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cancels[id] = struct{}{}
}
