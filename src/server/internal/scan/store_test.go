package scan_test

import (
	"database/sql"
	"encoding/json"
	"errors"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"outrider/internal/platform/db"
	"outrider/internal/platform/torcontrol"
	"outrider/internal/scan"
	"outrider/internal/scanner/feroxbuster"
	"outrider/internal/scanner/job"
	"outrider/internal/scanner/nuclei"
	"outrider/internal/scanner/testssl"
	"outrider/internal/scanner/zap"
	"outrider/internal/site"
)

// scanners are the bundled scanners, by their adapters' names, in an order
// that is not sorted, so a test can tell Enqueue's order from the names'.
var scanners = []string{zap.Name, nuclei.Name, testssl.Name, feroxbuster.Name}

// openDB opens a migrated database in a fresh temporary directory and closes
// it when the test ends.
func openDB(t *testing.T) *sql.DB {
	t.Helper()
	d, err := db.Open(t.Context(), filepath.Join(t.TempDir(), "outrider.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() {
		if err := d.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	if err := db.Migrate(t.Context(), d); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	return d
}

func newStore(t *testing.T) (*scan.Store, *sql.DB) {
	t.Helper()
	d := openDB(t)
	return scan.NewStore(d), d
}

func exec(t *testing.T, d *sql.DB, query string, args ...any) {
	t.Helper()
	if _, err := d.ExecContext(t.Context(), query, args...); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
}

func count(t *testing.T, d *sql.DB, query string, args ...any) int {
	t.Helper()
	var n int
	if err := d.QueryRowContext(t.Context(), query, args...).Scan(&n); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	return n
}

// addSite inserts a site by raw SQL, since package site owns the table.
func addSite(t *testing.T, d *sql.DB, name string) int64 {
	t.Helper()
	res, err := d.ExecContext(t.Context(), `INSERT INTO sites (name, created_at) VALUES (?, 0)`, name)
	if err != nil {
		t.Fatalf("insert site %s: %v", name, err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		t.Fatalf("insert site %s: read the id: %v", name, err)
	}
	return id
}

// enqueue queues a direct scan of the site by every bundled scanner, with one
// start URL per host.
func enqueue(t *testing.T, s *scan.Store, siteID int64, level job.Level, session bool, hosts ...string) scan.Scan {
	t.Helper()
	return enqueueOn(t, s, siteID, level, scan.RouteDirect, session, hosts...)
}

// enqueueOn queues a scan of the site on route by every bundled scanner, with
// one start URL per host.
func enqueueOn(t *testing.T, s *scan.Store, siteID int64, level job.Level, route scan.Route, session bool, hosts ...string) scan.Scan {
	t.Helper()
	urls := make([]string, 0, len(hosts))
	for _, h := range hosts {
		urls = append(urls, "https://"+h+"/")
	}
	sc, err := s.Enqueue(t.Context(), siteID, level, route, session, urls, hosts, scanners)
	if err != nil {
		t.Fatalf("Enqueue: %v", err)
	}
	return sc
}

func markRunning(t *testing.T, s *scan.Store, id int64) {
	t.Helper()
	if err := s.MarkRunning(t.Context(), id); err != nil {
		t.Fatalf("MarkRunning(%d): %v", id, err)
	}
}

func finish(t *testing.T, s *scan.Store, id int64, st scan.Status, errText string) {
	t.Helper()
	if err := s.Finish(t.Context(), id, st, errText); err != nil {
		t.Fatalf("Finish(%d, %v): %v", id, st, err)
	}
}

func updateRun(t *testing.T, s *scan.Store, id int64, r scan.Run) {
	t.Helper()
	if err := s.UpdateRun(t.Context(), id, r); err != nil {
		t.Fatalf("UpdateRun(%d, %+v): %v", id, r, err)
	}
}

// ended is a scan of the site that ran and ended in st, a terminal status.
func ended(t *testing.T, s *scan.Store, siteID int64, level job.Level, session bool, st scan.Status, hosts ...string) scan.Scan {
	t.Helper()
	sc := enqueue(t, s, siteID, level, session, hosts...)
	markRunning(t, s, sc.ID)
	finish(t, s, sc.ID, st, "")
	return get(t, s, sc.ID)
}

func get(t *testing.T, s *scan.Store, id int64) scan.Scan {
	t.Helper()
	sc, err := s.Get(t.Context(), id)
	if err != nil {
		t.Fatalf("Get(%d): %v", id, err)
	}
	return sc
}

// runOf is the scan's run of scanner.
func runOf(t *testing.T, sc scan.Scan, scanner string) scan.Run {
	t.Helper()
	for _, r := range sc.Runs {
		if r.Scanner == scanner {
			return r
		}
	}
	t.Fatalf("scan %d has no %s run: %+v", sc.ID, scanner, sc.Runs)
	return scan.Run{}
}

// within fails unless at is a UTC time from before to after.
func within(t *testing.T, what string, at, before, after time.Time) {
	t.Helper()
	if at.Location() != time.UTC || at.Before(before) || at.After(after) {
		t.Fatalf("%s = %v, want UTC between %v and %v", what, at, before, after)
	}
}

// textEnum is a type whose values the walk below can find without a list.
type textEnum interface {
	~int
	MarshalText() ([]byte, error)
}

// upFrom returns first and every value after it until MarshalText fails, so
// a value added to the type is covered without anyone listing it.
func upFrom[T textEnum](first T) []T {
	var all []T
	for v := first; ; v++ {
		if _, err := v.MarshalText(); err != nil {
			return all
		}
		all = append(all, v)
	}
}

// ids are the ids of scans, in order.
func ids(scans []scan.Scan) []int64 {
	out := make([]int64, 0, len(scans))
	for i := range scans {
		out = append(out, scans[i].ID)
	}
	return out
}

func TestEnqueueCreatesPendingRuns(t *testing.T) {
	s, d := newStore(t)
	shop := addSite(t, d, "Shop")
	urls := []string{"https://b.example/", "https://a.example/x", "http://b.example:8080/"}
	before := time.Now().Add(-time.Millisecond)
	got, err := s.Enqueue(t.Context(), shop, job.Attack, scan.RouteDirect, true, urls, []string{"b.example", "a.example", "b.example"}, scanners)
	after := time.Now()
	if err != nil {
		t.Fatalf("Enqueue: %v", err)
	}
	if got.ID < 1 || got.SiteID != shop || got.Level != job.Attack || !got.HasSession || !slices.Equal(got.URLs, urls) ||
		!slices.Equal(got.Hosts, []string{"a.example", "b.example"}) || got.Status != scan.Queued || got.Error != "" ||
		!got.StartedAt.IsZero() || !got.FinishedAt.IsZero() {
		t.Fatalf("Enqueue = %+v", got)
	}
	within(t, "QueuedAt", got.QueuedAt, before, after)
	// One pending run per scanner, in the order Enqueue received them.
	want := make([]scan.Run, 0, len(scanners))
	for _, name := range scanners {
		want = append(want, scan.Run{Scanner: name, State: scan.RunPending})
	}
	if !reflect.DeepEqual(got.Runs, want) {
		t.Fatalf("Runs = %+v, want %+v", got.Runs, want)
	}
	if read := get(t, s, got.ID); !reflect.DeepEqual(read, got) {
		t.Fatalf("Get = %+v, want what Enqueue returned, %+v", read, got)
	}

	// The hosts column holds them sorted, each once, comma-joined, and the
	// URLs are a JSON array as they were given.
	var hosts, urlsJSON string
	if err := d.QueryRowContext(t.Context(), `SELECT hosts, urls FROM scans WHERE id = ?`, got.ID).Scan(&hosts, &urlsJSON); err != nil {
		t.Fatalf("read the row: %v", err)
	}
	if hosts != "a.example,b.example" || urlsJSON != `["https://b.example/","https://a.example/x","http://b.example:8080/"]` {
		t.Fatalf("hosts = %q, urls = %q", hosts, urlsJSON)
	}

	// The JSON leaves out the times not reached yet (R40).
	raw, err := json.Marshal(got)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	for _, key := range []string{`"status":"queued"`, `"level":"attack"`, `"route":"direct"`, `"has_session":true`, `"queued_at":"`,
		`"hosts":["a.example","b.example"]`, `{"scanner":"zap","state":"pending"}`} {
		if !strings.Contains(string(raw), key) {
			t.Errorf("scan JSON %s has no %s", raw, key)
		}
	}
	for _, key := range []string{`"started_at"`, `"finished_at"`, `"error"`, `"phase"`, `"version"`} {
		if strings.Contains(string(raw), key) {
			t.Errorf("scan JSON %s has %s, which is unset", raw, key)
		}
	}

	// A scan with no URLs, hosts or scanners has empty lists, never nil.
	bare, err := s.Enqueue(t.Context(), shop, job.Safe, scan.RouteDirect, false, nil, nil, nil)
	if err != nil {
		t.Fatalf("Enqueue with no lists: %v", err)
	}
	both := []scan.Scan{bare, get(t, s, bare.ID)}
	for i := range both {
		if sc := both[i]; sc.URLs == nil || len(sc.URLs) != 0 || sc.Hosts == nil || len(sc.Hosts) != 0 || sc.Runs == nil || len(sc.Runs) != 0 {
			t.Fatalf("a scan with no lists = %#v, want empty lists", sc)
		}
	}
}

func TestEnqueueIsAtomic(t *testing.T) {
	s, d := newStore(t)
	shop := addSite(t, d, "Shop")
	urls, hosts := []string{"https://a.example/"}, []string{"a.example"}
	cases := []struct {
		name     string
		siteID   int64
		level    job.Level
		route    scan.Route
		scanners []string
	}{
		{"a scanner named twice", shop, job.Safe, scan.RouteDirect, []string{zap.Name, nuclei.Name, zap.Name}},
		{"an unset level", shop, 0, scan.RouteDirect, scanners},
		{"an unset route", shop, job.Safe, 0, scanners},
		{"a site that does not exist", shop + 100, job.Safe, scan.RouteDirect, scanners},
	}
	for _, tc := range cases {
		if _, err := s.Enqueue(t.Context(), tc.siteID, tc.level, tc.route, false, urls, hosts, tc.scanners); err == nil {
			t.Errorf("Enqueue with %s succeeded", tc.name)
		}
	}
	if n := count(t, d, `SELECT count(*) FROM scans`) + count(t, d, `SELECT count(*) FROM scanner_runs`); n != 0 {
		t.Fatalf("failed Enqueues left %d rows", n)
	}
	if _, err := s.Get(t.Context(), 1); !errors.Is(err, scan.ErrNotFound) {
		t.Fatalf("Get of a scan that does not exist = %v, want ErrNotFound", err)
	}
}

func TestNextQueuedIsOldest(t *testing.T) {
	s, d := newStore(t)
	next := func() (scan.Scan, bool) {
		t.Helper()
		sc, ok, err := s.NextQueued(t.Context())
		if err != nil {
			t.Fatalf("NextQueued: %v", err)
		}
		return sc, ok
	}
	if sc, ok := next(); ok {
		t.Fatalf("NextQueued with no scans = %+v, true", sc)
	}
	a, b := addSite(t, d, "A"), addSite(t, d, "B")
	// One queue for every site.
	first := enqueue(t, s, b, job.Safe, false, "b.example")
	second := enqueue(t, s, a, job.Attack, true, "a.example")
	third := enqueue(t, s, b, job.Safe, false, "b.example")
	if sc, ok := next(); !ok || !reflect.DeepEqual(sc, first) {
		t.Fatalf("NextQueued = %+v, %v, want the first scan, %+v", sc, ok, first)
	}
	markRunning(t, s, first.ID)
	if sc, ok := next(); !ok || sc.ID != second.ID {
		t.Fatalf("NextQueued with the first running = %d, %v, want %d", sc.ID, ok, second.ID)
	}
	finish(t, s, second.ID, scan.Cancelled, "")
	if sc, ok := next(); !ok || sc.ID != third.ID {
		t.Fatalf("NextQueued with the second cancelled = %d, %v, want %d", sc.ID, ok, third.ID)
	}
	markRunning(t, s, third.ID)
	if sc, ok := next(); ok {
		t.Fatalf("NextQueued with none queued = %+v, true", sc)
	}
}

func TestListForSiteIsNewestFirst(t *testing.T) {
	s, d := newStore(t)
	shop, other := addSite(t, d, "Shop"), addSite(t, d, "Other")
	if got, err := s.ListForSite(t.Context(), shop); err != nil || got == nil || len(got) != 0 {
		t.Fatalf("ListForSite of a site with no scans = %#v, %v, want an empty list", got, err)
	}
	old := ended(t, s, shop, job.Safe, false, scan.Completed, "a.example")
	enqueue(t, s, other, job.Safe, false, "o.example")
	mid := enqueue(t, s, shop, job.Attack, false, "a.example")
	markRunning(t, s, mid.ID)
	updateRun(t, s, mid.ID, scan.Run{Scanner: nuclei.Name, State: scan.RunRunning, Phase: "templates"})
	newest := enqueue(t, s, shop, job.Safe, true, "a.example")
	got, err := s.ListForSite(t.Context(), shop)
	if err != nil {
		t.Fatalf("ListForSite: %v", err)
	}
	if want := []int64{newest.ID, mid.ID, old.ID}; !slices.Equal(ids(got), want) {
		t.Fatalf("ListForSite = scans %v, want %v", ids(got), want)
	}
	// Each scan comes with its own runs, as Get reads them.
	for i := range got {
		if read := get(t, s, got[i].ID); !reflect.DeepEqual(got[i], read) {
			t.Fatalf("ListForSite[%d] = %+v, want what Get reads, %+v", i, got[i], read)
		}
	}
	if r := runOf(t, got[1], nuclei.Name); r.State != scan.RunRunning || r.Phase != "templates" {
		t.Fatalf("the running scan's nuclei run = %+v", r)
	}
}

func TestTransitionsAreGuarded(t *testing.T) {
	s, d := newStore(t)
	shop := addSite(t, d, "Shop")

	sc := enqueue(t, s, shop, job.Safe, false, "a.example")
	before := time.Now().Add(-time.Millisecond)
	markRunning(t, s, sc.ID)
	after := time.Now()
	running := get(t, s, sc.ID)
	if running.Status != scan.Running {
		t.Fatalf("after MarkRunning the status is %v", running.Status)
	}
	within(t, "StartedAt", running.StartedAt, before, after)
	// The runs wait for the worker.
	if r := runOf(t, running, zap.Name); r.State != scan.RunPending {
		t.Fatalf("after MarkRunning the zap run is %v", r.State)
	}
	if err := s.MarkRunning(t.Context(), sc.ID); !errors.Is(err, scan.ErrConflict) {
		t.Fatalf("MarkRunning twice = %v, want ErrConflict", err)
	}
	if again := get(t, s, sc.ID); !reflect.DeepEqual(again, running) {
		t.Fatalf("a refused MarkRunning changed the scan to %+v", again)
	}

	finish(t, s, sc.ID, scan.Completed, "")
	done := get(t, s, sc.ID)
	for _, st := range []scan.Status{scan.Completed, scan.Failed, scan.Cancelled} {
		if err := s.Finish(t.Context(), sc.ID, st, "too late"); !errors.Is(err, scan.ErrConflict) {
			t.Fatalf("Finish(%v) of a completed scan = %v, want ErrConflict", st, err)
		}
	}
	if err := s.MarkRunning(t.Context(), sc.ID); !errors.Is(err, scan.ErrConflict) {
		t.Fatalf("MarkRunning of a completed scan = %v, want ErrConflict", err)
	}
	if err := s.UpdateRun(t.Context(), sc.ID, scan.Run{Scanner: zap.Name, State: scan.RunRunning}); !errors.Is(err, scan.ErrConflict) {
		t.Fatalf("UpdateRun of a completed scan = %v, want ErrConflict", err)
	}
	if again := get(t, s, sc.ID); !reflect.DeepEqual(again, done) {
		t.Fatalf("refused writes changed the completed scan to %+v, from %+v", again, done)
	}

	// A queued scan can end without running, but its runs move only once it
	// runs.
	queued := enqueue(t, s, shop, job.Safe, false, "a.example")
	if err := s.UpdateRun(t.Context(), queued.ID, scan.Run{Scanner: zap.Name, State: scan.RunRunning}); !errors.Is(err, scan.ErrConflict) {
		t.Fatalf("UpdateRun of a queued scan = %v, want ErrConflict", err)
	}
	finish(t, s, queued.ID, scan.Cancelled, "")

	// A status a scan does not end in, a state a run does not move to, and a
	// scanner the scan has no run for are each an error of their own, and
	// change nothing.
	other := enqueue(t, s, shop, job.Safe, false, "a.example")
	for _, st := range []scan.Status{0, scan.Queued, scan.Running} {
		err := s.Finish(t.Context(), other.ID, st, "")
		if err == nil || errors.Is(err, scan.ErrConflict) || errors.Is(err, scan.ErrNotFound) {
			t.Fatalf("Finish(%v) = %v, want an error of its own", st, err)
		}
	}
	markRunning(t, s, other.ID)
	for _, r := range []scan.Run{
		{Scanner: zap.Name},
		{Scanner: zap.Name, State: scan.RunPending},
		{Scanner: "w3af", State: scan.RunRunning},
	} {
		err := s.UpdateRun(t.Context(), other.ID, r)
		if err == nil || errors.Is(err, scan.ErrConflict) || errors.Is(err, scan.ErrNotFound) {
			t.Fatalf("UpdateRun(%+v) = %v, want an error of its own", r, err)
		}
	}
	if got := get(t, s, other.ID); got.Status != scan.Running || runOf(t, got, zap.Name).State != scan.RunPending {
		t.Fatalf("refused calls changed the scan to %+v", got)
	}
}

func TestMissingScanIsNotFound(t *testing.T) {
	s, d := newStore(t)
	shop := addSite(t, d, "Shop")
	sc := enqueue(t, s, shop, job.Safe, false, "a.example")
	markRunning(t, s, sc.ID)
	// The scan goes with its site, as a site deleted mid-scan takes it (R36).
	exec(t, d, `DELETE FROM sites WHERE id = ?`, shop)
	refused := []scan.Refused{{Host: "b.example", Port: 443, Reason: "out of scope"}}
	for _, id := range []int64{sc.ID, sc.ID + 100} {
		_, getErr := s.Get(t.Context(), id)
		calls := map[string]error{
			"Get":          getErr,
			"MarkRunning":  s.MarkRunning(t.Context(), id),
			"UpdateRun":    s.UpdateRun(t.Context(), id, scan.Run{Scanner: zap.Name, State: scan.RunRunning}),
			"Finish":       s.Finish(t.Context(), id, scan.Failed, ""),
			"SaveRefusals": s.SaveRefusals(t.Context(), id, refused),
			"Delete":       s.Delete(t.Context(), id),
		}
		for name, err := range calls {
			if !errors.Is(err, scan.ErrNotFound) || errors.Is(err, scan.ErrConflict) {
				t.Errorf("%s of missing scan %d = %v, want ErrNotFound alone", name, id, err)
			}
		}
	}
}

func TestUpdateRunRecordsWhatTheScannerReported(t *testing.T) {
	s, d := newStore(t)
	sc := enqueue(t, s, addSite(t, d, "Shop"), job.Safe, false, "a.example")
	markRunning(t, s, sc.ID)

	before := time.Now().Add(-time.Millisecond)
	// The store keeps its own times and ignores the run's.
	updateRun(t, s, sc.ID, scan.Run{Scanner: zap.Name, State: scan.RunRunning, Phase: "spidering", Version: "2.16.1",
		StartedAt: time.Unix(1, 0), FinishedAt: time.Unix(2, 0)})
	after := time.Now()
	got := get(t, s, sc.ID)
	r := runOf(t, got, zap.Name)
	if r.State != scan.RunRunning || r.Phase != "spidering" || r.Version != "2.16.1" || r.Error != "" || !r.FinishedAt.IsZero() {
		t.Fatalf("the running zap run = %+v", r)
	}
	within(t, "the zap run's StartedAt", r.StartedAt, before, after)

	// A later report keeps the first start. Aged by raw SQL, so a new stamp
	// cannot pass by landing in the same millisecond.
	exec(t, d, `UPDATE scanner_runs SET started_at = 1000 WHERE scan_id = ? AND scanner = ?`, sc.ID, zap.Name)
	updateRun(t, s, sc.ID, scan.Run{Scanner: zap.Name, State: scan.RunRunning, Phase: "active scan", Version: "2.16.1"})
	got = get(t, s, sc.ID)
	r = runOf(t, got, zap.Name)
	if r.Phase != "active scan" || !r.StartedAt.Equal(time.UnixMilli(1000)) {
		t.Fatalf("after a second report the zap run = %+v", r)
	}

	before = time.Now().Add(-time.Millisecond)
	updateRun(t, s, sc.ID, scan.Run{Scanner: zap.Name, State: scan.RunTimedOut, Phase: "active scan", Version: "2.16.1"})
	after = time.Now()
	got = get(t, s, sc.ID)
	r = runOf(t, got, zap.Name)
	if r.State != scan.RunTimedOut || !r.StartedAt.Equal(time.UnixMilli(1000)) {
		t.Fatalf("the timed-out zap run = %+v", r)
	}
	within(t, "the zap run's FinishedAt", r.FinishedAt, before, after)
	// An ended run takes no more reports.
	if err := s.UpdateRun(t.Context(), sc.ID, scan.Run{Scanner: zap.Name, State: scan.RunCompleted}); !errors.Is(err, scan.ErrConflict) {
		t.Fatalf("UpdateRun of an ended run = %v, want ErrConflict", err)
	}

	// A run can end straight from pending, and then has no start.
	updateRun(t, s, sc.ID, scan.Run{Scanner: nuclei.Name, State: scan.RunFailed, Error: "nuclei exited with status 2"})
	got = get(t, s, sc.ID)
	r = runOf(t, got, nuclei.Name)
	if r.State != scan.RunFailed || r.Error != "nuclei exited with status 2" ||
		!r.StartedAt.IsZero() || r.FinishedAt.IsZero() {
		t.Fatalf("the failed nuclei run = %+v", r)
	}
	// The other run and the scan are untouched.
	if got.Status != scan.Running || runOf(t, got, testssl.Name).State != scan.RunPending {
		t.Fatalf("after the zap and nuclei reports the scan is %+v", got)
	}
}

func TestFinishEndsOpenRuns(t *testing.T) {
	cases := []struct {
		status scan.Status
		runs   scan.RunState
	}{
		{scan.Cancelled, scan.RunCancelled},
		{scan.Failed, scan.RunFailed},
		{scan.Completed, scan.RunFailed},
	}
	for _, tc := range cases {
		t.Run(tc.status.String(), func(t *testing.T) {
			s, d := newStore(t)
			sc := enqueue(t, s, addSite(t, d, "Shop"), job.Safe, false, "a.example")
			markRunning(t, s, sc.ID)
			updateRun(t, s, sc.ID, scan.Run{Scanner: zap.Name, State: scan.RunCompleted, Version: "2.16.1"})
			updateRun(t, s, sc.ID, scan.Run{Scanner: nuclei.Name, State: scan.RunRunning, Phase: "templates"})
			zapRun := runOf(t, get(t, s, sc.ID), zap.Name)
			nucleiStart := runOf(t, get(t, s, sc.ID), nuclei.Name).StartedAt

			before := time.Now().Add(-time.Millisecond)
			finish(t, s, sc.ID, tc.status, "the egress scope could not be published")
			after := time.Now()
			got := get(t, s, sc.ID)
			if got.Status != tc.status || got.Error != "the egress scope could not be published" {
				t.Fatalf("the finished scan = %+v", got)
			}
			within(t, "FinishedAt", got.FinishedAt, before, after)
			// The ended run stays as it was, the open ones end with the scan.
			if r := runOf(t, got, zap.Name); !reflect.DeepEqual(r, zapRun) {
				t.Fatalf("the completed zap run became %+v, from %+v", r, zapRun)
			}
			for _, name := range []string{nuclei.Name, testssl.Name} {
				r := runOf(t, got, name)
				if r.State != tc.runs || r.Error != got.Error || !r.FinishedAt.Equal(got.FinishedAt) {
					t.Fatalf("the open %s run ended as %+v, want %v with the scan's error and end", name, r, tc.runs)
				}
			}
			if !runOf(t, got, nuclei.Name).StartedAt.Equal(nucleiStart) || !runOf(t, got, testssl.Name).StartedAt.IsZero() {
				t.Fatalf("ending the runs changed their starts: %+v", got.Runs)
			}
		})
	}

	// Cancelling a queued scan ends its pending runs.
	s, d := newStore(t)
	sc := enqueue(t, s, addSite(t, d, "Shop"), job.Safe, false, "a.example")
	finish(t, s, sc.ID, scan.Cancelled, "")
	for _, r := range get(t, s, sc.ID).Runs {
		if r.State != scan.RunCancelled || r.FinishedAt.IsZero() {
			t.Fatalf("a run of the cancelled queued scan is %+v", r)
		}
	}
}

func TestRecoverAfterRestart(t *testing.T) {
	s, d := newStore(t)
	shop := addSite(t, d, "Shop")
	done := ended(t, s, shop, job.Safe, false, scan.Completed, "a.example")
	running := enqueue(t, s, shop, job.Safe, false, "a.example")
	markRunning(t, s, running.ID)
	updateRun(t, s, running.ID, scan.Run{Scanner: zap.Name, State: scan.RunRunning, Phase: "spidering"})
	updateRun(t, s, running.ID, scan.Run{Scanner: nuclei.Name, State: scan.RunCompleted})
	nucleiRun := runOf(t, get(t, s, running.ID), nuclei.Name)
	withSession := enqueue(t, s, shop, job.Safe, true, "a.example")
	withoutSession := enqueue(t, s, shop, job.Attack, false, "a.example")
	alsoWithSession := enqueue(t, s, shop, job.Attack, true, "a.example")

	before := time.Now().Add(-time.Millisecond)
	lost, err := s.Recover(t.Context())
	after := time.Now()
	if err != nil {
		t.Fatalf("Recover: %v", err)
	}
	if want := []int64{withSession.ID, alsoWithSession.ID}; !slices.Equal(lost, want) {
		t.Fatalf("Recover returned %v, want the queued scans with a session, %v", lost, want)
	}

	// The running scan fails, and with it every run it had open.
	got := get(t, s, running.ID)
	if got.Status != scan.Failed || got.Error != "Outrider restarted mid-scan" {
		t.Fatalf("the running scan became %+v", got)
	}
	within(t, "FinishedAt", got.FinishedAt, before, after)
	for _, name := range []string{zap.Name, testssl.Name} {
		if r := runOf(t, got, name); r.State != scan.RunFailed || r.Error != got.Error || r.FinishedAt.IsZero() {
			t.Fatalf("the open %s run became %+v", name, r)
		}
	}
	if r := runOf(t, got, nuclei.Name); !reflect.DeepEqual(r, nucleiRun) {
		t.Fatalf("the ended nuclei run became %+v, from %+v", r, nucleiRun)
	}

	// A queued scan with a session fails, since its session is gone, and one
	// without stays queued for the worker.
	for _, id := range lost {
		got := get(t, s, id)
		if got.Status != scan.Failed || got.Error != "the session was lost in a restart, start the scan again" || got.FinishedAt.IsZero() {
			t.Fatalf("queued scan %d with a session became %+v", id, got)
		}
		for _, r := range got.Runs {
			if r.State != scan.RunFailed || r.Error != got.Error {
				t.Fatalf("a run of queued scan %d became %+v", id, r)
			}
		}
	}
	if got := get(t, s, withoutSession.ID); !reflect.DeepEqual(got, withoutSession) {
		t.Fatalf("the queued scan without a session became %+v", got)
	}
	if got := get(t, s, done.ID); !reflect.DeepEqual(got, done) {
		t.Fatalf("the completed scan became %+v", got)
	}

	// A second Recover finds nothing to do.
	again, err := s.Recover(t.Context())
	if err != nil || len(again) != 0 {
		t.Fatalf("a second Recover = %v, %v, want nothing", again, err)
	}
}

func TestBaselinePicksLikeForLike(t *testing.T) {
	s, d := newStore(t)
	shop, other := addSite(t, d, "Shop"), addSite(t, d, "Other")
	hosts := []string{"a.example", "b.example"}

	first := ended(t, s, shop, job.Safe, false, scan.Completed, hosts...)
	latest := ended(t, s, shop, job.Safe, false, scan.Completed, hosts...)
	// Each of these comes later than latest, so the first filter missing
	// would pick it.
	ended(t, s, shop, job.Safe, false, scan.Failed, hosts...)
	ended(t, s, shop, job.Safe, false, scan.Cancelled, hosts...)
	ended(t, s, shop, job.Attack, false, scan.Completed, hosts...)
	ended(t, s, shop, job.Safe, true, scan.Completed, hosts...)
	ended(t, s, shop, job.Safe, false, scan.Completed, "a.example")
	ended(t, s, shop, job.Safe, false, scan.Completed, "a.example", "b.example", "c.example")
	ended(t, s, other, job.Safe, false, scan.Completed, hosts...)
	// The current scan names the same hosts in another order and once more.
	current := enqueue(t, s, shop, job.Safe, false, "b.example", "a.example", "b.example")
	// A later match is no baseline for an earlier scan.
	ended(t, s, shop, job.Safe, false, scan.Completed, hosts...)

	baseline := func(sc scan.Scan) (scan.Scan, bool) {
		t.Helper()
		got, ok, err := s.Baseline(t.Context(), sc)
		if err != nil {
			t.Fatalf("Baseline(%d): %v", sc.ID, err)
		}
		return got, ok
	}
	if got, ok := baseline(current); !ok || !reflect.DeepEqual(got, latest) {
		t.Fatalf("Baseline = %+v, %v, want the latest like scan, %+v", got, ok, latest)
	}
	// Hosts compare as a set, whatever order the scan holds them in.
	current.Hosts = []string{"b.example", "a.example"}
	if got, ok := baseline(current); !ok || got.ID != latest.ID {
		t.Fatalf("Baseline with the hosts out of order = %d, %v, want %d", got.ID, ok, latest.ID)
	}
	if got, ok := baseline(latest); !ok || got.ID != first.ID {
		t.Fatalf("Baseline of the latest = %d, %v, want the first, %d", got.ID, ok, first.ID)
	}
	if got, ok := baseline(first); ok {
		t.Fatalf("Baseline of the first like scan = %d, true, want none", got.ID)
	}
}

func TestDeleteOnlyTerminal(t *testing.T) {
	s, d := newStore(t)
	shop := addSite(t, d, "Shop")
	queued := enqueue(t, s, shop, job.Safe, false, "a.example")
	running := enqueue(t, s, shop, job.Safe, false, "a.example")
	markRunning(t, s, running.ID)
	for _, id := range []int64{queued.ID, running.ID} {
		if err := s.Delete(t.Context(), id); !errors.Is(err, scan.ErrConflict) {
			t.Fatalf("Delete of a %v scan = %v, want ErrConflict", get(t, s, id).Status, err)
		}
		get(t, s, id)
	}

	for _, st := range []scan.Status{scan.Completed, scan.Failed, scan.Cancelled} {
		sc := ended(t, s, shop, job.Safe, false, st, "a.example")
		exec(t, d, `INSERT INTO findings (scan_id, fingerprint, scanner, rule_id, host, title, severity, refs, locations,
			location_count, partial) VALUES (?, 'fp', 'zap', '1', 'a.example', 'A finding', 'low', '[]', '[]', 0, 0)`, sc.ID)
		if err := s.SaveRefusals(t.Context(), sc.ID, []scan.Refused{{Host: "b.example", Port: 443, Reason: "out of scope"}}); err != nil {
			t.Fatalf("SaveRefusals: %v", err)
		}
		if err := s.Delete(t.Context(), sc.ID); err != nil {
			t.Fatalf("Delete of a %v scan: %v", st, err)
		}
		if _, err := s.Get(t.Context(), sc.ID); !errors.Is(err, scan.ErrNotFound) {
			t.Fatalf("Get of the deleted %v scan = %v, want ErrNotFound", st, err)
		}
		for _, table := range []string{"scanner_runs", "findings", "refusals"} {
			if n := count(t, d, `SELECT count(*) FROM `+table+` WHERE scan_id = ?`, sc.ID); n != 0 {
				t.Fatalf("the deleted %v scan left %d rows in %s", st, n, table)
			}
		}
		if err := s.Delete(t.Context(), sc.ID); !errors.Is(err, scan.ErrNotFound) {
			t.Fatalf("Delete twice = %v, want ErrNotFound", err)
		}
	}
}

func TestHasActive(t *testing.T) {
	// The store answers for site.Store, which cmd/outrider wires it into.
	var _ site.ActiveScans = (*scan.Store)(nil)
	s, d := newStore(t)
	shop, other := addSite(t, d, "Shop"), addSite(t, d, "Other")
	active := func(siteID int64) bool {
		t.Helper()
		ok, err := s.HasActive(t.Context(), siteID)
		if err != nil {
			t.Fatalf("HasActive(%d): %v", siteID, err)
		}
		return ok
	}
	if active(shop) {
		t.Fatal("a site with no scans has one active")
	}
	sc := enqueue(t, s, shop, job.Safe, false, "a.example")
	if !active(shop) || active(other) {
		t.Fatalf("with a queued scan of Shop, HasActive is %v for Shop and %v for Other", active(shop), active(other))
	}
	markRunning(t, s, sc.ID)
	if !active(shop) {
		t.Fatal("a site with a running scan has none active")
	}
	finish(t, s, sc.ID, scan.Completed, "")
	enqueue(t, s, other, job.Safe, false, "o.example")
	if active(shop) || !active(other) || active(other+100) {
		t.Fatalf("after Shop's scan ended, HasActive is %v for Shop, %v for Other and %v for no site",
			active(shop), active(other), active(other+100))
	}
}

func TestRefusalsRoundTrip(t *testing.T) {
	s, d := newStore(t)
	shop := addSite(t, d, "Shop")
	sc := enqueue(t, s, shop, job.Safe, false, "a.example")
	markRunning(t, s, sc.ID)
	in := []scan.Refused{
		{Host: "b.example", Port: 443, Reason: "out of scope"},
		{Host: "a.example", Port: 8443, Reason: "port out of scope"},
		{Host: "a.example", Port: 443, Reason: "private address"},
		{Host: "b.example", Port: 443, Reason: "out of scope"},
	}
	want := []scan.Refused{in[2], in[1], in[0]}
	refusals := func(id int64) []scan.Refused {
		t.Helper()
		got, err := s.Refusals(t.Context(), id)
		if err != nil {
			t.Fatalf("Refusals(%d): %v", id, err)
		}
		return got
	}
	if got := refusals(sc.ID); got == nil || len(got) != 0 {
		t.Fatalf("Refusals of a scan with none = %#v, want an empty list", got)
	}
	// Saved twice, as a retry after a crash would: each refusal once, in
	// host, port and reason order.
	for range 2 {
		if err := s.SaveRefusals(t.Context(), sc.ID, in); err != nil {
			t.Fatalf("SaveRefusals: %v", err)
		}
		if got := refusals(sc.ID); !reflect.DeepEqual(got, want) {
			t.Fatalf("Refusals = %+v, want %+v", got, want)
		}
	}
	// No refusals is a no-op, even for a scan that does not exist.
	for _, rs := range [][]scan.Refused{nil, {}} {
		if err := s.SaveRefusals(t.Context(), sc.ID+100, rs); err != nil {
			t.Fatalf("SaveRefusals(%#v) = %v, want nil", rs, err)
		}
	}
	// A scan's refusals are its own, and stay once it ends.
	other := enqueue(t, s, shop, job.Safe, false, "a.example")
	if got := refusals(other.ID); len(got) != 0 {
		t.Fatalf("another scan's Refusals = %+v", got)
	}
	finish(t, s, sc.ID, scan.Completed, "")
	if got := refusals(sc.ID); !reflect.DeepEqual(got, want) {
		t.Fatalf("Refusals after the scan ended = %+v, want %+v", got, want)
	}
	raw, err := json.Marshal(want[0])
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	if string(raw) != `{"host":"a.example","port":443,"reason":"private address"}` {
		t.Fatalf("refusal JSON = %s", raw)
	}
}

// TestStatesRoundTripThroughTheDatabase puts every level, route, status and
// run state through its CHECKed column and reads it back, so the CHECK lists
// in the migrations cannot drift from the Go text forms unseen.
func TestStatesRoundTripThroughTheDatabase(t *testing.T) {
	s, d := newStore(t)
	shop := addSite(t, d, "Shop")

	// Each walk must reach the last value known today, or a broken
	// MarshalText would leave nothing to check.
	levels := upFrom(job.Safe)
	if !slices.Contains(levels, job.Attack) {
		t.Fatalf("the walk found the levels %v", levels)
	}
	for _, level := range levels {
		sc := enqueue(t, s, shop, level, false, "a.example")
		if got := get(t, s, sc.ID).Level; got != level {
			t.Fatalf("level %v came back as %v", level, got)
		}
	}

	routes := upFrom(scan.RouteDirect)
	if !slices.Contains(routes, scan.RouteTor) {
		t.Fatalf("the walk found the routes %v", routes)
	}
	for _, route := range routes {
		sc := enqueueOn(t, s, shop, job.Safe, route, false, "a.example")
		if got := get(t, s, sc.ID).Route; got != route {
			t.Fatalf("route %v came back as %v", route, got)
		}
		var text string
		if err := d.QueryRowContext(t.Context(), `SELECT route FROM scans WHERE id = ?`, sc.ID).Scan(&text); err != nil || text != route.String() {
			t.Fatalf("route %v is stored as %q, %v", route, text, err)
		}
	}

	statuses := upFrom(scan.Queued)
	if !slices.Contains(statuses, scan.Cancelled) {
		t.Fatalf("the walk found the statuses %v", statuses)
	}
	for _, st := range statuses {
		sc := enqueue(t, s, shop, job.Safe, false, "a.example")
		if st != scan.Queued {
			markRunning(t, s, sc.ID)
		}
		if st != scan.Queued && st != scan.Running {
			finish(t, s, sc.ID, st, "")
		}
		if got := get(t, s, sc.ID).Status; got != st {
			t.Fatalf("status %v came back as %v", st, got)
		}
		var text string
		if err := d.QueryRowContext(t.Context(), `SELECT status FROM scans WHERE id = ?`, sc.ID).Scan(&text); err != nil || text != st.String() {
			t.Fatalf("status %v is stored as %q, %v", st, text, err)
		}
	}

	states := upFrom(scan.RunPending)
	if !slices.Contains(states, scan.RunTimedOut) {
		t.Fatalf("the walk found the run states %v", states)
	}
	for _, rs := range states {
		sc := enqueue(t, s, shop, job.Safe, false, "a.example")
		markRunning(t, s, sc.ID)
		if rs != scan.RunPending {
			updateRun(t, s, sc.ID, scan.Run{Scanner: zap.Name, State: rs})
		}
		got := get(t, s, sc.ID)
		if r := runOf(t, got, zap.Name); r.State != rs {
			t.Fatalf("run state %v came back as %v", rs, r.State)
		}
	}

	// The text forms parse back, and nothing else does.
	for _, st := range statuses {
		var got scan.Status
		if err := got.UnmarshalText([]byte(st.String())); err != nil || got != st {
			t.Fatalf("UnmarshalText(%q) = %v, %v", st.String(), got, err)
		}
	}
	for _, rs := range states {
		if got, err := scan.ParseRunState(rs.String()); err != nil || got != rs {
			t.Fatalf("ParseRunState(%q) = %v, %v", rs.String(), got, err)
		}
	}
	if _, err := scan.ParseStatus("Queued"); err == nil {
		t.Fatal("ParseStatus accepted Queued")
	}
	if _, err := scan.ParseRunState("timed-out"); err == nil {
		t.Fatal("ParseRunState accepted timed-out")
	}
	if _, err := scan.Status(0).MarshalText(); err == nil {
		t.Fatal("the unset status marshals")
	}
	if _, err := scan.RunState(0).MarshalText(); err == nil {
		t.Fatal("the unset run state marshals")
	}
}

func TestLimitsCoverEveryScannerLevelAndRoute(t *testing.T) {
	routes := upFrom(scan.RouteDirect)
	for _, name := range scanners {
		for _, level := range upFrom(job.Safe) {
			for _, route := range routes {
				l := scan.LimitsFor(name, level, route)
				// Above 1000 a second ZAP reads the rate as no limit at all.
				if l.Deadline <= 0 || l.Rate.RequestsPerSecond < 1 || l.Rate.RequestsPerSecond > 1000 || l.Rate.Concurrency < 1 {
					t.Errorf("LimitsFor(%s, %v, %v) = %+v", name, level, route, l)
				}
				// Only direct rows grow with the start URLs, and of them not
				// feroxbuster's Attack row, whose 4 hours are the whole job's.
				perURL := route == scan.RouteDirect && (name != feroxbuster.Name || level != job.Attack)
				if l.PerStartURL != perURL {
					t.Errorf("LimitsFor(%s, %v, %v).PerStartURL = %v, want %v", name, level, route, l.PerStartURL, perURL)
				}
				want := l.Deadline
				if perURL {
					want *= 3
				}
				if got := l.JobDeadline(3); got != want {
					t.Errorf("LimitsFor(%s, %v, %v).JobDeadline(3) = %v, want %v", name, level, route, got, want)
				}
			}
		}
	}
	for _, l := range []scan.Limits{scan.LimitsFor("w3af", job.Safe, scan.RouteDirect), scan.LimitsFor(zap.Name, job.Safe, 0)} {
		if l != (scan.Limits{}) {
			t.Fatalf("LimitsFor of an unknown scanner or route = %+v, want none", l)
		}
	}
}

func TestEnqueueStoresTheRoute(t *testing.T) {
	s, d := newStore(t)
	shop := addSite(t, d, "Shop")
	got, err := s.Enqueue(t.Context(), shop, job.Attack, scan.RouteTor, false, []string{"https://a.example/"},
		[]string{"a.example"}, scanners)
	if err != nil {
		t.Fatalf("Enqueue: %v", err)
	}
	if got.Route != scan.RouteTor {
		t.Fatalf("Enqueue = %+v, want a Tor scan", got)
	}
	if read := get(t, s, got.ID); !reflect.DeepEqual(read, got) {
		t.Fatalf("Get = %+v, want what Enqueue returned, %+v", read, got)
	}
	if n := count(t, d, `SELECT count(*) FROM scans WHERE id = ? AND route = 'tor'`, got.ID); n != 1 {
		t.Fatal("the route column does not hold tor")
	}
	raw, err := json.Marshal(got)
	if err != nil || !strings.Contains(string(raw), `"route":"tor"`) {
		t.Fatalf("scan JSON = %s, %v, want its route", raw, err)
	}
}

// New and fixed compare a scan only with an earlier scan of its own route, so
// a site that blocks Tor never makes its direct findings read as fixed.
func TestBaselineComparesOneRoute(t *testing.T) {
	s, d := newStore(t)
	shop := addSite(t, d, "Shop")
	endedOn := func(route scan.Route) scan.Scan {
		t.Helper()
		sc := enqueueOn(t, s, shop, job.Safe, route, false, "a.example")
		markRunning(t, s, sc.ID)
		finish(t, s, sc.ID, scan.Completed, "")
		return get(t, s, sc.ID)
	}
	baseline := func(sc scan.Scan) (int64, bool) {
		t.Helper()
		got, ok, err := s.Baseline(t.Context(), sc)
		if err != nil {
			t.Fatalf("Baseline(%d): %v", sc.ID, err)
		}
		return got.ID, ok
	}
	firstDirect := endedOn(scan.RouteDirect)
	firstTor := endedOn(scan.RouteTor)
	if id, ok := baseline(firstTor); ok {
		t.Fatalf("the first Tor scan's baseline = %d, want none, as the only earlier scan is direct", id)
	}
	// Each later scan comes after a scan of the other route, which the
	// route missing from the filter would pick.
	laterDirect := endedOn(scan.RouteDirect)
	laterTor := endedOn(scan.RouteTor)
	if id, ok := baseline(laterDirect); !ok || id != firstDirect.ID {
		t.Fatalf("the later direct scan's baseline = %d, %v, want %d", id, ok, firstDirect.ID)
	}
	if id, ok := baseline(laterTor); !ok || id != firstTor.ID {
		t.Fatalf("the later Tor scan's baseline = %d, %v, want %d", id, ok, firstTor.ID)
	}
}

// A blocked scan missed what the block hid, so a scan compared with it would
// read what it found again as new. The baseline is the latest like scan that
// completed without a blocked warning, and a scan whose earlier like scans
// were all blocked has none, as a site's first scan has none.
func TestBaselineSkipsBlockedScans(t *testing.T) {
	s, d := newStore(t)
	shop := addSite(t, d, "Shop")
	endedBlocked := func(blocked bool) scan.Scan {
		t.Helper()
		sc := enqueue(t, s, shop, job.Safe, false, "a.example")
		markRunning(t, s, sc.ID)
		if blocked {
			if err := s.SetBlocked(t.Context(), sc.ID, "zap met a challenge or a wall status in 70% of its 1000 answers."); err != nil {
				t.Fatalf("SetBlocked: %v", err)
			}
		}
		finish(t, s, sc.ID, scan.Completed, "")
		return get(t, s, sc.ID)
	}
	baseline := func(sc scan.Scan) (int64, bool) {
		t.Helper()
		got, ok, err := s.Baseline(t.Context(), sc)
		if err != nil {
			t.Fatalf("Baseline(%d): %v", sc.ID, err)
		}
		return got.ID, ok
	}

	firstBlocked := endedBlocked(true)
	secondBlocked := endedBlocked(true)
	if id, ok := baseline(secondBlocked); ok {
		t.Fatalf("the baseline of a scan whose only earlier like scan was blocked = %d, want none", id)
	}
	if id, ok := baseline(firstBlocked); ok {
		t.Fatalf("the first scan's baseline = %d, want none", id)
	}
	clean := endedBlocked(false)
	if id, ok := baseline(clean); ok {
		t.Fatalf("the baseline of a scan after two blocked ones = %d, want none", id)
	}
	// The blocked scan comes later than clean, so a filter that let it in
	// would pick it.
	endedBlocked(true)
	current := endedBlocked(false)
	if id, ok := baseline(current); !ok || id != clean.ID {
		t.Fatalf("the baseline of a scan after a clean and a blocked one = %d, %v, want the clean one, %d", id, ok, clean.ID)
	}
}

// The worker records that a running scan's start probe checked its start URLs
// for redirects, and the scan keeps it once it ended. A scan that has not
// started or has ended takes none, a missing one is ErrNotFound, and a scan
// queued as a row from before the column existed reads as not checked.
func TestSetRedirectsCheckedOnlyWhileRunning(t *testing.T) {
	s, d := newStore(t)
	shop := addSite(t, d, "Shop")
	sc := enqueue(t, s, shop, job.Safe, false, "a.example")
	if got := get(t, s, sc.ID); got.RedirectsChecked || sc.RedirectsChecked {
		t.Fatalf("a queued scan reads as checked: stored %+v, queued %+v", got, sc)
	}
	if err := s.SetRedirectsChecked(t.Context(), sc.ID); !errors.Is(err, scan.ErrConflict) {
		t.Fatalf("SetRedirectsChecked of a queued scan = %v, want ErrConflict", err)
	}
	markRunning(t, s, sc.ID)
	if err := s.SetRedirectsChecked(t.Context(), sc.ID); err != nil {
		t.Fatalf("SetRedirectsChecked of a running scan: %v", err)
	}
	if got := get(t, s, sc.ID); !got.RedirectsChecked {
		t.Fatalf("after SetRedirectsChecked the scan reads %+v, want it checked", got)
	}
	finish(t, s, sc.ID, scan.Completed, "")
	if got := get(t, s, sc.ID); !got.RedirectsChecked {
		t.Fatalf("once completed the scan reads %+v, want it still checked", got)
	}
	if err := s.SetRedirectsChecked(t.Context(), sc.ID); !errors.Is(err, scan.ErrConflict) {
		t.Fatalf("SetRedirectsChecked of a completed scan = %v, want ErrConflict", err)
	}
	if err := s.SetRedirectsChecked(t.Context(), sc.ID+100); !errors.Is(err, scan.ErrNotFound) {
		t.Fatalf("SetRedirectsChecked of a missing scan = %v, want ErrNotFound", err)
	}
	if list, err := s.ListForSite(t.Context(), shop); err != nil || len(list) != 1 || !list[0].RedirectsChecked {
		t.Fatalf("ListForSite = %+v, %v, want the scan checked", list, err)
	}
}

// A scan keeps each exit once, in the order first seen. An exit Tor had no
// router status for, so with no address, takes the address a later read
// finds, and an address once known is kept. Exits go with their scan.
func TestExitsRoundTrip(t *testing.T) {
	s, d := newStore(t)
	shop := addSite(t, d, "Shop")
	sc := enqueueOn(t, s, shop, job.Safe, scan.RouteTor, false, "a.example")
	markRunning(t, s, sc.ID)
	exits := func(id int64) []torcontrol.Exit {
		t.Helper()
		got, err := s.Exits(t.Context(), id)
		if err != nil {
			t.Fatalf("Exits(%d): %v", id, err)
		}
		return got
	}
	if got := exits(sc.ID); got == nil || len(got) != 0 {
		t.Fatalf("Exits of a scan with none = %#v, want an empty list", got)
	}

	const (
		alpha   = "A1B2C3D4E5F60718293A4B5C6D7E8F9012345678"
		bravo   = "3C4D5E6F708192A3B4C5D6E7F8091A2B3C4D5E6F"
		charlie = "9A8B7C6D5E4F30211203F4E5D6C7B8A9F0E1D2C3"
	)
	reads := [][]torcontrol.Exit{
		{{Fingerprint: alpha, Nickname: "ExitAlpha"}, {Fingerprint: bravo, Nickname: "ExitBravo", Address: "203.0.113.41"}},
		{
			{Fingerprint: charlie, Nickname: "ExitCharlie", Address: "192.0.2.77"},
			{Fingerprint: alpha, Nickname: "ExitAlpha", Address: "198.51.100.23"},
			{Fingerprint: bravo, Nickname: "ExitBravo"},
		},
		{{Fingerprint: bravo, Nickname: "ExitBravo", Address: "203.0.113.99"}, {Fingerprint: alpha, Nickname: "ExitAlpha"}},
	}
	for _, read := range reads {
		if err := s.SaveExits(t.Context(), sc.ID, read); err != nil {
			t.Fatalf("SaveExits(%+v): %v", read, err)
		}
	}
	want := []torcontrol.Exit{
		{Fingerprint: alpha, Nickname: "ExitAlpha", Address: "198.51.100.23"},
		{Fingerprint: bravo, Nickname: "ExitBravo", Address: "203.0.113.41"},
		{Fingerprint: charlie, Nickname: "ExitCharlie", Address: "192.0.2.77"},
	}
	if got := exits(sc.ID); !reflect.DeepEqual(got, want) {
		t.Fatalf("Exits = %+v, want %+v", got, want)
	}

	// No exits is a no-op, even for a scan that does not exist, and a scan
	// that does not exist is ErrNotFound.
	for _, es := range [][]torcontrol.Exit{nil, {}} {
		if err := s.SaveExits(t.Context(), sc.ID+100, es); err != nil {
			t.Fatalf("SaveExits(%#v) = %v, want nil", es, err)
		}
	}
	if err := s.SaveExits(t.Context(), sc.ID+100, want); !errors.Is(err, scan.ErrNotFound) {
		t.Fatalf("SaveExits of a missing scan = %v, want ErrNotFound", err)
	}
	other := enqueueOn(t, s, shop, job.Safe, scan.RouteTor, false, "a.example")
	if got := exits(other.ID); len(got) != 0 {
		t.Fatalf("another scan's Exits = %+v", got)
	}

	finish(t, s, sc.ID, scan.Completed, "")
	if got := exits(sc.ID); !reflect.DeepEqual(got, want) {
		t.Fatalf("Exits after the scan ended = %+v, want %+v", got, want)
	}
	if err := s.Delete(t.Context(), sc.ID); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if n := count(t, d, `SELECT count(*) FROM scan_exits`); n != 0 {
		t.Fatalf("%d exits left after their scan was deleted", n)
	}
}

// The worker records why a scan reads as blocked while the scan runs, and the
// scan keeps it once it ended. A scan that has not started or has ended takes
// none, and a missing one is ErrNotFound.
func TestSetBlockedOnlyWhileRunning(t *testing.T) {
	s, d := newStore(t)
	shop := addSite(t, d, "Shop")
	const reason = "Blocked through Tor at the start: https://a.example/."

	sc := enqueueOn(t, s, shop, job.Safe, scan.RouteTor, false, "a.example")
	if got := get(t, s, sc.ID); got.BlockedWarning || got.BlockedReason != "" || sc.BlockedWarning || sc.BlockedReason != "" {
		t.Fatalf("a queued scan is blocked: stored %+v, queued %+v", got, sc)
	}
	if err := s.SetBlocked(t.Context(), sc.ID, reason); !errors.Is(err, scan.ErrConflict) {
		t.Fatalf("SetBlocked of a queued scan = %v, want ErrConflict", err)
	}
	markRunning(t, s, sc.ID)
	if err := s.SetBlocked(t.Context(), sc.ID, reason); err != nil {
		t.Fatalf("SetBlocked of a running scan: %v", err)
	}
	if got := get(t, s, sc.ID); !got.BlockedWarning || got.BlockedReason != reason {
		t.Fatalf("after SetBlocked the scan is blocked %v with %q, want %q", got.BlockedWarning, got.BlockedReason, reason)
	}
	const more = reason + " zap met a challenge or a wall status in 70% of its 1000 answers."
	if err := s.SetBlocked(t.Context(), sc.ID, more); err != nil {
		t.Fatalf("SetBlocked again: %v", err)
	}
	finish(t, s, sc.ID, scan.Completed, "")
	done := get(t, s, sc.ID)
	if !done.BlockedWarning || done.BlockedReason != more {
		t.Fatalf("once completed the scan is blocked %v with %q, want %q", done.BlockedWarning, done.BlockedReason, more)
	}
	if err := s.SetBlocked(t.Context(), sc.ID, reason); !errors.Is(err, scan.ErrConflict) {
		t.Fatalf("SetBlocked of a completed scan = %v, want ErrConflict", err)
	}
	if again := get(t, s, sc.ID); !reflect.DeepEqual(again, done) {
		t.Fatalf("a refused SetBlocked changed the scan to %+v, from %+v", again, done)
	}
	if err := s.SetBlocked(t.Context(), sc.ID+100, reason); !errors.Is(err, scan.ErrNotFound) {
		t.Fatalf("SetBlocked of a missing scan = %v, want ErrNotFound", err)
	}
	listed, err := s.ListForSite(t.Context(), shop)
	if err != nil || len(listed) != 1 || listed[0].BlockedReason != more {
		t.Fatalf("ListForSite = %+v, %v, want the scan with its blocked reason", listed, err)
	}
}

// hexOf is a SHA-256 fingerprint as status.json carries one: 64 lowercase hex
// characters, here all c.
func hexOf(c byte) string {
	return strings.Repeat(string(c), 64)
}

// certAt is a certificate with the fingerprint hexOf(c) on host and port.
func certAt(host string, port int, c byte) job.Certificate {
	return job.Certificate{Host: host, Port: port, SHA256: hexOf(c)}
}

// certified is a completed scan of the site on route that recorded certs, as
// the worker stores a completed run's.
func certified(t *testing.T, s *scan.Store, siteID int64, route scan.Route, certs ...job.Certificate) scan.Scan {
	t.Helper()
	sc := enqueueOn(t, s, siteID, job.Safe, route, false, "shop.example")
	markRunning(t, s, sc.ID)
	if err := s.SaveCertificates(t.Context(), sc.ID, certs); err != nil {
		t.Fatalf("SaveCertificates(%d, %+v): %v", sc.ID, certs, err)
	}
	finish(t, s, sc.ID, scan.Completed, "")
	return get(t, s, sc.ID)
}

// certChanged is CertificateChanged of sc.
func certChanged(t *testing.T, s *scan.Store, sc scan.Scan) bool {
	t.Helper()
	changed, err := s.CertificateChanged(t.Context(), sc)
	if err != nil {
		t.Fatalf("CertificateChanged(%d): %v", sc.ID, err)
	}
	return changed
}

// storedCertificates are the certificates stored for the scan, ordered by
// host, port and fingerprint.
func storedCertificates(t *testing.T, d *sql.DB, id int64) []job.Certificate {
	t.Helper()
	rows, err := d.QueryContext(t.Context(), `SELECT host, port, sha256 FROM scan_certificates WHERE scan_id = ?
		ORDER BY host, port, sha256`, id)
	if err != nil {
		t.Fatalf("read the certificates of scan %d: %v", id, err)
	}
	defer rows.Close()
	certs := []job.Certificate{}
	for rows.Next() {
		var c job.Certificate
		if err := rows.Scan(&c.Host, &c.Port, &c.SHA256); err != nil {
			t.Fatalf("read a certificate of scan %d: %v", id, err)
		}
		certs = append(certs, c)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("read the certificates of scan %d: %v", id, err)
	}
	return certs
}

// A scan keeps each certificate once, however often a retry saves it, and the
// certificates go with their scan. No certificates is a no-op, and a scan that
// does not exist is ErrNotFound.
func TestSaveCertificatesKeepsEachOnceWithItsScan(t *testing.T) {
	s, d := newStore(t)
	shop := addSite(t, d, "Shop")
	sc := enqueue(t, s, shop, job.Safe, false, "shop.example")
	markRunning(t, s, sc.ID)
	certs := []job.Certificate{certAt("shop.example", 443, 'a'), certAt("shop.example", 443, 'b')}
	twice := []job.Certificate{certs[0], certs[1], certs[0]}
	for range 2 {
		if err := s.SaveCertificates(t.Context(), sc.ID, twice); err != nil {
			t.Fatalf("SaveCertificates: %v", err)
		}
	}
	if got := storedCertificates(t, d, sc.ID); !reflect.DeepEqual(got, certs) {
		t.Fatalf("stored %+v, want %+v", got, certs)
	}
	for _, none := range [][]job.Certificate{nil, {}} {
		if err := s.SaveCertificates(t.Context(), sc.ID+100, none); err != nil {
			t.Fatalf("SaveCertificates(%#v) = %v, want nil", none, err)
		}
	}
	if err := s.SaveCertificates(t.Context(), sc.ID+100, certs); !errors.Is(err, scan.ErrNotFound) {
		t.Fatalf("SaveCertificates of a missing scan = %v, want ErrNotFound", err)
	}
	finish(t, s, sc.ID, scan.Completed, "")
	if err := s.Delete(t.Context(), sc.ID); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if n := count(t, d, `SELECT count(*) FROM scan_certificates`); n != 0 {
		t.Fatalf("%d certificates left after their scan was deleted", n)
	}
}

// A scan's certificate on a host and port compares with the latest earlier
// scan of its site that recorded one there, of either route: a Tor scan with
// the direct scans' certificate is unchanged, a Tor scan with another is
// changed, and a direct scan after it compares with it. The site's first scan
// and a scan that recorded none have nothing to compare, and another site's
// scans of the same host never count. Later scans are not earlier ones, so
// each answer holds once every scan is stored.
func TestCertificateChangedAgainstEarlierScansOfEitherRoute(t *testing.T) {
	s, d := newStore(t)
	shop, other := addSite(t, d, "Shop"), addSite(t, d, "Other")
	at := func(c byte) []job.Certificate { return []job.Certificate{certAt("shop.example", 443, c)} }
	steps := []struct {
		what  string
		site  int64
		route scan.Route
		certs []job.Certificate
		want  bool
	}{
		{"another site's first scan", other, scan.RouteDirect, at('f'), false},
		{"the site's first scan, direct with A", shop, scan.RouteDirect, at('a'), false},
		{"a Tor scan with A", shop, scan.RouteTor, at('a'), false},
		{"a Tor scan with B", shop, scan.RouteTor, at('b'), true},
		{"another site's scan with A, against that site's", other, scan.RouteTor, at('a'), true},
		{"a scan that recorded none", shop, scan.RouteDirect, nil, false},
		{"a direct scan with B, against the Tor scan with B", shop, scan.RouteDirect, at('b'), false},
	}
	scans := make([]scan.Scan, 0, len(steps))
	for _, st := range steps {
		scans = append(scans, certified(t, s, st.site, st.route, st.certs...))
	}
	for i, st := range steps {
		if got := certChanged(t, s, scans[i]); got != st.want {
			t.Errorf("%s: CertificateChanged = %v, want %v", st.what, got, st.want)
		}
	}
}

// Each host and port compares with its own earlier record alone: a host or
// port the scan has no certificate on, or that no earlier scan recorded one
// on, changes nothing, while a certificate seen before on another host or
// port, or one of a host's two certificates missing, is a change. A host's
// latest earlier record may be older than another host's.
func TestCertificateChangedComparesEachHostAndPort(t *testing.T) {
	before := []job.Certificate{
		certAt("shop.example", 443, 'a'),
		certAt("api.example", 443, 'b'), certAt("api.example", 443, 'c'),
		certAt("api.example", 8443, 'd'),
	}
	cases := []struct {
		what  string
		certs []job.Certificate
		want  bool
	}{
		{"every certificate as before", before, false},
		{"one host's alone", []job.Certificate{certAt("shop.example", 443, 'a')}, false},
		{"another port of a host alone", []job.Certificate{certAt("api.example", 8443, 'd')}, false},
		{"a new host", []job.Certificate{certAt("shop.example", 443, 'a'), certAt("new.example", 443, 'e')}, false},
		{"a new port of a host", []job.Certificate{certAt("shop.example", 8443, 'e')}, false},
		{"another host's certificate", []job.Certificate{certAt("shop.example", 443, 'b')}, true},
		{"another port's certificate", []job.Certificate{certAt("api.example", 8443, 'b')}, true},
		{"one of a host's two certificates", []job.Certificate{certAt("api.example", 443, 'b')}, true},
		{"a third certificate on a host", append(slices.Clone(before), certAt("api.example", 443, 'e')), true},
	}
	for _, tc := range cases {
		t.Run(tc.what, func(t *testing.T) {
			s, d := newStore(t)
			shop := addSite(t, d, "Shop")
			certified(t, s, shop, scan.RouteDirect, before...)
			// A scan between them that saw shop.example alone leaves the
			// other hosts' latest earlier record the first scan's.
			certified(t, s, shop, scan.RouteDirect, certAt("shop.example", 443, 'a'))
			sc := certified(t, s, shop, scan.RouteTor, tc.certs...)
			if got := certChanged(t, s, sc); got != tc.want {
				t.Fatalf("CertificateChanged = %v, want %v", got, tc.want)
			}
		})
	}
}
