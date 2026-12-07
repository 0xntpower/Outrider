package scan

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"outrider/internal/egress"
	"outrider/internal/finding"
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

// Scope publishes the running scan's scope to egress and reads back what
// egress refused. egress.ScopeFile implements it.
type Scope interface {
	Publish(s egress.Scope) error
	Clear() error
	Refusals(scanID int64) ([]egress.Refusal, error)
}

// Config sets how the worker drives the scanners. NewService refuses a Poll,
// Stall or Grace that is not positive.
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
	// Proxy is the egress address each job sends its requests through.
	Proxy string // http://outrider-egress:3128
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
	}{{"Poll", c.Poll}, {"Stall", c.Stall}, {"Grace", c.Grace}}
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
// Safe for concurrent use. Recover runs once before Run, and Run once.
type Service struct {
	store    *Store
	sites    Sites
	findings Findings
	// dirs are the scanners' job directories, sorted by name, the order a
	// scan's runs take.
	dirs  []dir
	scope Scope
	cfg   Config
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
}

// NewService returns the service of the scans in store. scanners are the job
// directories by scanner name, every scan runs all of them, and scope is
// where the running scan's scope goes. A Config with a duration that is not
// positive is an error naming each, so the server fails at its start rather
// than with a worker that cannot run.
func NewService(store *Store, sites Sites, findings Findings, scanners map[string]Scanner, scope Scope, cfg Config) (*Service, error) {
	if err := cfg.validate(); err != nil {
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
		scope:    scope,
		cfg:      cfg,
		wake:     make(chan struct{}, 1),
		sessions: make(map[int64]job.Headers),
		cancels:  make(map[int64]struct{}),
	}, nil
}

// Start queues a scan of the site at level, by every scanner, and wakes the
// worker. An attack scan needs confirmAttack. headers is the session, empty
// for none: it must pass job.ValidateHeaders, and every start URL of the site
// must be https, so the session never crosses the wire in clear text, and
// off a logout path, which every scanner leaves out of a session job. A
// request that fails any of these is an error matching ErrInvalid, and
// nothing is queued. A site that does not exist is the Sites error, which
// site.Store gives as site.ErrNotFound.
func (s *Service) Start(ctx context.Context, siteID int64, level job.Level, confirmAttack bool, headers job.Headers) (Scan, error) {
	if err := checkRequest(level, confirmAttack, headers); err != nil {
		return Scan{}, err
	}
	st, err := s.sites.Get(ctx, siteID)
	if err != nil {
		return Scan{}, fmt.Errorf("start a scan of site %d: %w", siteID, err)
	}
	if len(headers) > 0 {
		if err := checkHTTPS(st.URLs); err != nil {
			return Scan{}, err
		}
		if err := checkLogout(st.URLs); err != nil {
			return Scan{}, err
		}
	}
	sc, err := s.enqueue(ctx, st, level, slices.Clone(headers))
	if err != nil {
		return Scan{}, fmt.Errorf("start a scan of site %d: %w", siteID, err)
	}
	s.wakeWorker()
	slog.InfoContext(ctx, "scan queued", "scan_id", sc.ID, "site_id", siteID, "level", level.String(),
		"has_session", sc.HasSession)
	return sc, nil
}

// checkRequest checks what Start is asked for that needs no site.
func checkRequest(level job.Level, confirmAttack bool, headers job.Headers) error {
	switch {
	case level != job.Safe && level != job.Attack:
		return invalid("Choose the scan's level, safe or attack.")
	case level == job.Attack && !confirmAttack:
		return invalid("An attack scan submits forms with attack payloads, which can send mail and create records " +
			"on the site. Confirm the attack to start it.")
	}
	// ValidateHeaders names a header by its position and never quotes it.
	if err := job.ValidateHeaders(headers); err != nil {
		return invalid("Session " + err.Error() + ", or start the scan without a session.")
	}
	return nil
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

// checkLogout refuses a session for a site with start URLs that
// job.LogoutPath matches, naming each. A session job never requests a URL on
// a logout path, as one may end the session, so ZAP, the crawl and the key
// check and fuzzing would leave out everything under it and the scan would
// still read complete.
func checkLogout(urls []string) error {
	var out []string
	for _, u := range urls {
		if job.LogoutPath.MatchString(u) {
			out = append(out, u)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return invalid("A scan with a session never requests a logout path, and these start URLs are on one: " +
		strings.Join(out, ", ") + ". Start the scan without a session, or from URLs off that path.")
}

// enqueue queues the scan, and holds a session scan's session for the
// worker. starting covers the gap between the two, so the worker never takes
// the session for lost while this Start still has it.
func (s *Service) enqueue(ctx context.Context, st site.Site, level job.Level, headers job.Headers) (Scan, error) {
	names := make([]string, 0, len(s.dirs))
	for _, d := range s.dirs {
		names = append(names, d.name)
	}
	if len(headers) == 0 {
		return s.store.Enqueue(ctx, st.ID, level, false, st.URLs, st.Hosts, names)
	}
	s.mu.Lock()
	s.starting++
	s.mu.Unlock()
	sc, err := s.store.Enqueue(ctx, st.ID, level, true, st.URLs, st.Hosts, names)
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

// Delete deletes a scan that has ended, with its runs, findings and
// refusals. A queued or running scan is an error matching ErrConflict whose
// message tells the owner to cancel it first, and a missing one ErrNotFound.
func (s *Service) Delete(ctx context.Context, id int64) error {
	err := s.store.Delete(ctx, id)
	if errors.Is(err, ErrConflict) {
		return fmt.Errorf("delete scan %d: %w", id, deleteActive)
	}
	return err
}

// Recover settles what a restart left behind, and runs before Run. The
// store's Recover fails the scans the restart interrupted, every scanner's
// job directory is cleared, so each runner abandons the job it holds, and the
// scope is cleared, so egress refuses everything until the next scan. The
// service forgets the session of each queued scan the store failed.
//
// A scope it cannot clear is an error, since egress would keep admitting the
// interrupted scan's hosts. A job directory it cannot clear is logged: the
// scanner side can leave one the server cannot empty, a restart would meet it
// again, and the scanner's runs fail with reasonClear until it clears.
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
	if err := s.scope.Clear(); err != nil {
		return fmt.Errorf("recover the scan service: clear the scope: %w", err)
	}
	return nil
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
