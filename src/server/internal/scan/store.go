package scan

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"outrider/internal/platform/db"
	"outrider/internal/platform/torcontrol"
	"outrider/internal/scanner/job"
)

// queryTimeout bounds each Store call. A write can wait the database's 5 s
// busy timeout for another process's lock, so it leaves room past that.
const queryTimeout = 10 * time.Second

// The errors Recover gives the scans a restart interrupted, and their open
// runs.
const (
	restartedMidScan = "Outrider restarted mid-scan"
	sessionLost      = "the session was lost in a restart, start the scan again"
)

// selectScans begins every query that reads scans. It gives one row per run,
// the scan's columns first, and one row with NULL run columns for a scan
// without runs. scanner_runs' key is not an INTEGER PRIMARY KEY, so its rowid
// grows with each insert, and ordering by it gives a scan's runs in the order
// Enqueue inserted them.
const selectScans = `SELECT s.id, s.site_id, s.level, s.route, s.has_session, s.urls, s.hosts, s.status, s.error,
	s.blocked, s.redirects_checked, s.queued_at, s.started_at, s.finished_at,
	r.scanner, r.state, r.phase, r.version, r.error, r.started_at, r.finished_at
	FROM scans AS s LEFT JOIN scanner_runs AS r ON r.scan_id = s.id `

// The errors Store returns for a request it cannot carry out. Their messages
// are fit to show the owner.
var (
	// ErrNotFound means no scan has the id. The worker reads it as a scan
	// deleted with its site.
	ErrNotFound = errors.New("no such scan")
	// ErrConflict means the scan, or the run, is not in a state the call can
	// act on: it has moved on already, or it has not ended yet.
	ErrConflict = errors.New("the scan's state does not allow this")
)

// Store keeps scans in the scans, scanner_runs, refusals, scan_exits and
// scan_certificates tables, which it alone writes (HRA 2.2). Every transition
// is one guarded write, WHERE the row is in the state the transition leaves,
// with RowsAffected checked (HRG 7.1). A write that finds the scan in another state changes nothing
// and answers ErrConflict, and one that finds no scan answers ErrNotFound.
// The store stamps every time from the server's clock.
//
// A Store is safe for concurrent use.
type Store struct {
	db *sql.DB
}

// NewStore returns the store of the scans in db.
func NewStore(db *sql.DB) *Store {
	return &Store{db: db}
}

// Enqueue queues a scan of the site at level on route, with one pending run
// per scanner in the order given, in one transaction. urls are the site's
// start URLs and hosts their hosts, kept as they are now. hasSession records
// only that the scan has a session. An unset level or route, a scanner named
// twice, or a site that does not exist fails, and leaves nothing behind.
func (s *Store) Enqueue(ctx context.Context, siteID int64, level job.Level, route Route, hasSession bool, urls, hosts, scanners []string) (Scan, error) {
	levelText, err := level.MarshalText()
	if err != nil {
		return Scan{}, fmt.Errorf("enqueue a scan of site %d: %w", siteID, err)
	}
	routeText, err := route.MarshalText()
	if err != nil {
		return Scan{}, fmt.Errorf("enqueue a scan of site %d: %w", siteID, err)
	}
	// The column is a JSON array, and a nil slice would encode as null.
	if urls == nil {
		urls = []string{}
	}
	urlsJSON, err := json.Marshal(urls)
	if err != nil {
		return Scan{}, fmt.Errorf("enqueue a scan of site %d: encode its URLs: %w", siteID, err)
	}
	joined := joinHosts(hosts)
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	queued := time.Now().UnixMilli()
	var id int64
	err = db.InTx(ctx, s.db, func(tx *sql.Tx) error {
		// The JSON goes in as text, since the column is TEXT in a STRICT
		// table and a []byte would bind as a BLOB.
		res, err := tx.ExecContext(ctx, `INSERT INTO scans (site_id, level, route, has_session, urls, hosts, status, queued_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			siteID, string(levelText), string(routeText), hasSession, string(urlsJSON), joined, Queued.String(), queued)
		if err != nil {
			return fmt.Errorf("insert: %w", err)
		}
		if id, err = res.LastInsertId(); err != nil {
			return fmt.Errorf("read the new id: %w", err)
		}
		for _, name := range scanners {
			if _, err := tx.ExecContext(ctx, `INSERT INTO scanner_runs (scan_id, scanner, state) VALUES (?, ?, ?)`,
				id, name, RunPending.String()); err != nil {
				return fmt.Errorf("insert the %s run: %w", name, err)
			}
		}
		return nil
	})
	if err != nil {
		return Scan{}, fmt.Errorf("enqueue a scan of site %d: %w", siteID, err)
	}
	runs := make([]Run, 0, len(scanners))
	for _, name := range scanners {
		runs = append(runs, Run{Scanner: name, State: RunPending})
	}
	return Scan{
		ID: id, SiteID: siteID, Level: level, Route: route, HasSession: hasSession, URLs: urls, Hosts: splitHosts(joined),
		Status: Queued, QueuedAt: time.UnixMilli(queued).UTC(), Runs: runs,
	}, nil
}

// Get returns the scan with id and its runs, or ErrNotFound.
func (s *Store) Get(ctx context.Context, id int64) (Scan, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	scans, err := s.query(ctx, selectScans+`WHERE s.id = ? ORDER BY r.rowid`, id)
	if err != nil {
		return Scan{}, fmt.Errorf("get scan %d: %w", id, err)
	}
	if len(scans) == 0 {
		return Scan{}, fmt.Errorf("get scan %d: %w", id, ErrNotFound)
	}
	return scans[0], nil
}

// ListForSite returns the site's scans with their runs, newest first. A site
// without scans, or no site with the id, gives an empty list, never nil.
func (s *Store) ListForSite(ctx context.Context, siteID int64) ([]Scan, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	// Ids are AUTOINCREMENT, so they grow in the order scans were queued.
	scans, err := s.query(ctx, selectScans+`WHERE s.site_id = ? ORDER BY s.id DESC, r.rowid`, siteID)
	if err != nil {
		return nil, fmt.Errorf("list the scans of site %d: %w", siteID, err)
	}
	return scans, nil
}

// NextQueued returns the scan queued first among those still queued, of any
// site, and false when none is.
func (s *Store) NextQueued(ctx context.Context) (Scan, bool, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	scans, err := s.query(ctx, selectScans+`WHERE s.id = (SELECT id FROM scans WHERE status = ? ORDER BY id LIMIT 1)
		ORDER BY r.rowid`, Queued.String())
	if err != nil {
		return Scan{}, false, fmt.Errorf("next queued scan: %w", err)
	}
	if len(scans) == 0 {
		return Scan{}, false, nil
	}
	return scans[0], true, nil
}

// MarkRunning moves the scan from Queued to Running and stamps its StartedAt.
// Its runs stay pending until the worker reports them. A scan in any other
// state is ErrConflict, and a missing one ErrNotFound.
func (s *Store) MarkRunning(ctx context.Context, id int64) error {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	err := db.InTx(ctx, s.db, func(tx *sql.Tx) error {
		return guarded(ctx, tx, id, `UPDATE scans SET status = ?, started_at = ? WHERE id = ? AND status = ?`,
			Running.String(), time.Now().UnixMilli(), id, Queued.String())
	})
	if err != nil {
		return fmt.Errorf("mark scan %d running: %w", id, err)
	}
	return nil
}

// UpdateRun records what a scanner reported for its run in a running scan:
// r.State, r.Phase, r.Version and r.Error replace the run's. r.State is
// RunRunning or a state a run ends in, since no run returns to pending. The
// store stamps the run's StartedAt the first time it is RunRunning and its
// FinishedAt when it ends, and ignores r's own times. A run that has ended,
// or a scan that is not running, is ErrConflict, a missing scan ErrNotFound,
// and a scanner the scan has no run for an error of its own.
func (s *Store) UpdateRun(ctx context.Context, id int64, r Run) error {
	if r.State != RunRunning && !r.State.terminal() {
		return fmt.Errorf("update the %s run of scan %d: %v is not a state a run moves to", r.Scanner, id, r.State)
	}
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	now := time.Now().UnixMilli()
	started := sql.NullInt64{Int64: now, Valid: r.State == RunRunning}
	finished := sql.NullInt64{Int64: now, Valid: r.State.terminal()}
	err := db.InTx(ctx, s.db, func(tx *sql.Tx) error {
		n, err := rowsChanged(ctx, tx, `UPDATE scanner_runs
			SET state = ?, phase = ?, version = ?, error = ?, started_at = coalesce(started_at, ?), finished_at = ?
			WHERE scan_id = ? AND scanner = ? AND state IN (?, ?)
			AND EXISTS (SELECT 1 FROM scans WHERE id = ? AND status = ?)`,
			r.State.String(), r.Phase, r.Version, r.Error, started, finished,
			id, r.Scanner, RunPending.String(), RunRunning.String(), id, Running.String())
		if err != nil {
			return err
		}
		if n > 0 {
			return nil
		}
		return whyRunUnchanged(ctx, tx, id, r.Scanner)
	})
	if err != nil {
		return fmt.Errorf("update the %s run of scan %d: %w", r.Scanner, id, err)
	}
	return nil
}

// Finish moves a queued or running scan to st, which is Completed, Failed or
// Cancelled, with errText as its Error, and stamps its FinishedAt. In the
// same transaction it ends every run still pending or running, cancelled
// under a cancelled scan and failed otherwise, with errText as their Error
// and the scan's FinishedAt as theirs. A scan that has ended already is
// ErrConflict, and a missing one ErrNotFound.
func (s *Store) Finish(ctx context.Context, id int64, st Status, errText string) error {
	if !st.terminal() {
		return fmt.Errorf("finish scan %d: %v is not a status a scan ends in", id, st)
	}
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	err := db.InTx(ctx, s.db, func(tx *sql.Tx) error {
		return finish(ctx, tx, id, st, errText, time.Now().UnixMilli())
	})
	if err != nil {
		return fmt.Errorf("finish scan %d as %v: %w", id, st, err)
	}
	return nil
}

// SetBlocked records reason as why the running scan reads as blocked, in
// place of any reason it had, and the scan keeps it once it ended. A scan
// that is not running is ErrConflict, and a missing one ErrNotFound.
func (s *Store) SetBlocked(ctx context.Context, id int64, reason string) error {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	err := db.InTx(ctx, s.db, func(tx *sql.Tx) error {
		return guarded(ctx, tx, id, `UPDATE scans SET blocked = ? WHERE id = ? AND status = ?`, reason, id, Running.String())
	})
	if err != nil {
		return fmt.Errorf("record why scan %d reads as blocked: %w", id, err)
	}
	return nil
}

// SetRedirectsChecked records that the running scan's start probe put every
// start URL's redirect out of its scope on record, so its view lists a refusal
// of another host of the site as a hint (splitRefused). The scan keeps it once
// it ended. A scan that is not running is ErrConflict, and a missing one
// ErrNotFound.
func (s *Store) SetRedirectsChecked(ctx context.Context, id int64) error {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	err := db.InTx(ctx, s.db, func(tx *sql.Tx) error {
		return guarded(ctx, tx, id, `UPDATE scans SET redirects_checked = 1 WHERE id = ? AND status = ?`, id,
			Running.String())
	})
	if err != nil {
		return fmt.Errorf("record that scan %d's redirects were checked: %w", id, err)
	}
	return nil
}

// SaveRefusals stores the destinations egress refused or could not reach
// during the scan, and the hosts its start URLs redirect to off the site, in
// one transaction. A refusal the scan has already is skipped, so a retry
// after a crash succeeds. No refusals is a no-op, and a missing scan is
// ErrNotFound. The scan may be in any state.
func (s *Store) SaveRefusals(ctx context.Context, id int64, rs []Refused) error {
	if len(rs) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	err := db.InTx(ctx, s.db, func(tx *sql.Tx) error {
		if err := scanExists(ctx, tx, id); err != nil {
			return err
		}
		for _, r := range rs {
			if _, err := tx.ExecContext(ctx, `INSERT INTO refusals (scan_id, host, port, reason) VALUES (?, ?, ?, ?)
				ON CONFLICT (scan_id, host, port, reason) DO NOTHING`, id, r.Host, r.Port, r.Reason); err != nil {
				return fmt.Errorf("insert the refusal of %s port %d: %w", r.Host, r.Port, err)
			}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("save the refusals of scan %d: %w", id, err)
	}
	return nil
}

// Refusals returns the scan's refusals, ordered by host, port and reason.
// None, or no scan with the id, gives an empty list, never nil.
func (s *Store) Refusals(ctx context.Context, id int64) ([]Refused, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	rows, err := s.db.QueryContext(ctx, `SELECT host, port, reason FROM refusals WHERE scan_id = ?
		ORDER BY host, port, reason`, id)
	if err != nil {
		return nil, fmt.Errorf("refusals of scan %d: %w", id, err)
	}
	defer rows.Close()
	refusals := []Refused{}
	for rows.Next() {
		var r Refused
		if err := rows.Scan(&r.Host, &r.Port, &r.Reason); err != nil {
			return nil, fmt.Errorf("refusals of scan %d: read a row: %w", id, err)
		}
		refusals = append(refusals, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("refusals of scan %d: read the rows: %w", id, err)
	}
	return refusals, nil
}

// SaveExits stores the exits a Tor scan's circuits used, in one transaction,
// each once per scan. An exit the scan has already keeps its nickname, its
// first_seen and its address, unless that address is empty, as for an exit
// Tor had no router status for at an earlier read: a later read's address
// fills it. No exits is a no-op, and a missing scan is ErrNotFound. The scan
// may be in any state.
func (s *Store) SaveExits(ctx context.Context, id int64, exits []torcontrol.Exit) error {
	if len(exits) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	seen := time.Now().UnixMilli()
	err := db.InTx(ctx, s.db, func(tx *sql.Tx) error {
		if err := scanExists(ctx, tx, id); err != nil {
			return err
		}
		for _, e := range exits {
			if _, err := tx.ExecContext(ctx, `INSERT INTO scan_exits (scan_id, fingerprint, nickname, address, first_seen)
				VALUES (?, ?, ?, ?, ?)
				ON CONFLICT (scan_id, fingerprint) DO UPDATE SET address = excluded.address
				WHERE scan_exits.address = '' AND excluded.address != ''`,
				id, e.Fingerprint, e.Nickname, e.Address, seen); err != nil {
				return fmt.Errorf("insert the exit %s: %w", e.Fingerprint, err)
			}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("save the exits of scan %d: %w", id, err)
	}
	return nil
}

// Exits returns the exits the scan's circuits used, in the order SaveExits
// first saw them. None, or no scan with the id, gives an empty list, never
// nil.
func (s *Store) Exits(ctx context.Context, id int64) ([]torcontrol.Exit, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	// scan_exits' key is not an INTEGER PRIMARY KEY, so its rowid grows with
	// each insert, and an upsert keeps a row's rowid.
	rows, err := s.db.QueryContext(ctx, `SELECT fingerprint, nickname, address FROM scan_exits WHERE scan_id = ?
		ORDER BY rowid`, id)
	if err != nil {
		return nil, fmt.Errorf("exits of scan %d: %w", id, err)
	}
	defer rows.Close()
	exits := []torcontrol.Exit{}
	for rows.Next() {
		var e torcontrol.Exit
		if err := rows.Scan(&e.Fingerprint, &e.Nickname, &e.Address); err != nil {
			return nil, fmt.Errorf("exits of scan %d: read a row: %w", id, err)
		}
		exits = append(exits, e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("exits of scan %d: read the rows: %w", id, err)
	}
	return exits, nil
}

// SaveCertificates stores the certificates a run of the scan saw, each by its
// host, port and SHA-256 fingerprint, in one transaction. A certificate the
// scan has already is skipped, so a retry after a crash succeeds. No
// certificates is a no-op, and a missing scan is ErrNotFound. The caller
// keeps each to the scan's targets.
func (s *Store) SaveCertificates(ctx context.Context, id int64, certs []job.Certificate) error {
	if len(certs) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	err := db.InTx(ctx, s.db, func(tx *sql.Tx) error {
		if err := scanExists(ctx, tx, id); err != nil {
			return err
		}
		for _, c := range certs {
			if _, err := tx.ExecContext(ctx, `INSERT INTO scan_certificates (scan_id, host, port, sha256) VALUES (?, ?, ?, ?)
				ON CONFLICT (scan_id, host, port, sha256) DO NOTHING`, id, c.Host, c.Port, c.SHA256); err != nil {
				return fmt.Errorf("insert a certificate of %s port %d: %w", c.Host, c.Port, err)
			}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("save the certificates of scan %d: %w", id, err)
	}
	return nil
}

// CertificateChanged reports whether, for any host and port of sc's
// certificates, the latest earlier scan of sc's site that recorded one there,
// of either route, recorded another set of fingerprints. A host and port that
// sc has no certificate on, or that no earlier scan recorded one on, compares
// with nothing, so the site's first scan, a scan whose run saw none and a new
// start URL's host are never changed. Earlier is queued earlier, the order
// scans run in.
func (s *Store) CertificateChanged(ctx context.Context, sc Scan) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	// Each row is one of sc's fingerprints, ours 1, or one of the latest
	// earlier scan's on a host and port of sc's, ours 0. A key holds each
	// fingerprint once, and the order lets the sets compare as slices.
	rows, err := s.db.QueryContext(ctx, `SELECT 1 AS ours, host, port, sha256 FROM scan_certificates WHERE scan_id = ?
		UNION ALL
		SELECT 0, k.host, k.port, c.sha256
		FROM (SELECT DISTINCT host, port FROM scan_certificates WHERE scan_id = ?) AS k
		JOIN scan_certificates AS c ON c.host = k.host AND c.port = k.port AND c.scan_id = (
			SELECT max(e.id) FROM scans AS e WHERE e.site_id = ? AND e.id < ? AND EXISTS (
				SELECT 1 FROM scan_certificates AS x WHERE x.scan_id = e.id AND x.host = k.host AND x.port = k.port))
		ORDER BY sha256`, sc.ID, sc.ID, sc.SiteID, sc.ID)
	if err != nil {
		return false, fmt.Errorf("compare the certificates of scan %d: %w", sc.ID, err)
	}
	defer rows.Close()
	type target struct {
		host string
		port int
	}
	mine, before := map[target][]string{}, map[target][]string{}
	for rows.Next() {
		var (
			ours bool
			t    target
			sum  string
		)
		if err := rows.Scan(&ours, &t.host, &t.port, &sum); err != nil {
			return false, fmt.Errorf("compare the certificates of scan %d: read a row: %w", sc.ID, err)
		}
		if ours {
			mine[t] = append(mine[t], sum)
		} else {
			before[t] = append(before[t], sum)
		}
	}
	if err := rows.Err(); err != nil {
		return false, fmt.Errorf("compare the certificates of scan %d: read the rows: %w", sc.ID, err)
	}
	for t, sums := range before {
		if !slices.Equal(mine[t], sums) {
			return true, nil
		}
	}
	return false, nil
}

// Recover settles, in one transaction, the scans a restart interrupted.
// Every running scan fails with "Outrider restarted mid-scan". Every queued
// scan with a session fails with "the session was lost in a restart, start
// the scan again", since its session lived only in memory. Their open runs
// fail with them, as Finish ends them. A queued scan without a session stays
// queued. Recover returns the ids of the queued scans it failed, in the
// order they were queued.
func (s *Store) Recover(ctx context.Context) (failedSessionScans []int64, err error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	now := time.Now().UnixMilli()
	err = db.InTx(ctx, s.db, func(tx *sql.Tx) error {
		_, err := failAll(ctx, tx, now, restartedMidScan, `SELECT id FROM scans WHERE status = ? ORDER BY id`,
			Running.String())
		if err != nil {
			return err
		}
		failedSessionScans, err = failAll(ctx, tx, now, sessionLost,
			`SELECT id FROM scans WHERE status = ? AND has_session = 1 ORDER BY id`, Queued.String())
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("recover the scans a restart interrupted: %w", err)
	}
	return failedSessionScans, nil
}

// Baseline returns the scan that sc's findings compare with: of the scans of
// sc's site queued before sc that completed without a blocked warning, the
// latest with sc's level, sc's route, sc's HasSession and the same hosts. It
// returns false when there is none. A blocked scan missed what the block hid,
// which would read as new in the next scan, so it is never a baseline. A site
// can block one route and not the other, so new and fixed never mix routes.
// Hosts compare in the stored form, sorted and each once, so their order in
// sc.Hosts does not matter.
func (s *Store) Baseline(ctx context.Context, sc Scan) (Scan, bool, error) {
	level, err := sc.Level.MarshalText()
	if err != nil {
		return Scan{}, false, fmt.Errorf("baseline of scan %d: %w", sc.ID, err)
	}
	route, err := sc.Route.MarshalText()
	if err != nil {
		return Scan{}, false, fmt.Errorf("baseline of scan %d: %w", sc.ID, err)
	}
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	scans, err := s.query(ctx, selectScans+`WHERE s.id = (SELECT id FROM scans
		WHERE site_id = ? AND id < ? AND status = ? AND blocked = '' AND level = ? AND route = ? AND has_session = ?
		AND hosts = ? ORDER BY id DESC LIMIT 1) ORDER BY r.rowid`,
		sc.SiteID, sc.ID, Completed.String(), string(level), string(route), sc.HasSession, joinHosts(sc.Hosts))
	if err != nil {
		return Scan{}, false, fmt.Errorf("baseline of scan %d: %w", sc.ID, err)
	}
	if len(scans) == 0 {
		return Scan{}, false, nil
	}
	return scans[0], true, nil
}

// HasActive reports whether the site has a scan queued or running. It
// answers site.ActiveScans for site.Store.
func (s *Store) HasActive(ctx context.Context, siteID int64) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	var active bool
	err := s.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM scans WHERE site_id = ? AND status IN (?, ?))`,
		siteID, Queued.String(), Running.String()).Scan(&active)
	if err != nil {
		return false, fmt.Errorf("check site %d for an active scan: %w", siteID, err)
	}
	return active, nil
}

// Delete deletes a scan that has ended, and with it its runs, findings,
// refusals, exits and certificates. A queued or running scan is ErrConflict,
// and a missing one ErrNotFound.
func (s *Store) Delete(ctx context.Context, id int64) error {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	err := db.InTx(ctx, s.db, func(tx *sql.Tx) error {
		return guarded(ctx, tx, id, `DELETE FROM scans WHERE id = ? AND status IN (?, ?, ?)`,
			id, Completed.String(), Failed.String(), Cancelled.String())
	})
	if err != nil {
		return fmt.Errorf("delete scan %d: %w", id, err)
	}
	return nil
}

// query runs q, selectScans followed by a WHERE and an ORDER BY that keeps
// each scan's rows together and its runs in rowid order, and returns the
// scans. No rows is an empty list.
func (s *Store) query(ctx context.Context, q string, args ...any) ([]Scan, error) {
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("query: %w", err)
	}
	defer rows.Close()
	scans := []Scan{}
	for rows.Next() {
		sc, err := scanRow(rows)
		if err != nil {
			return nil, err
		}
		if n := len(scans); n > 0 && scans[n-1].ID == sc.ID {
			scans[n-1].Runs = append(scans[n-1].Runs, sc.Runs...)
			continue
		}
		scans = append(scans, sc)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read the rows: %w", err)
	}
	return scans, nil
}

// scanRow reads the row rows is on, as selectScans selects it, into a scan
// whose Runs hold the row's run, or none for a scan without runs.
func scanRow(rows *sql.Rows) (Scan, error) {
	var (
		sc                                     Scan
		level, route, status, urls, hosts      string
		queued                                 int64
		started, finished, runStart, runFinish sql.NullInt64
		scanner, state, phase, version, runErr sql.NullString
	)
	err := rows.Scan(&sc.ID, &sc.SiteID, &level, &route, &sc.HasSession, &urls, &hosts, &status, &sc.Error,
		&sc.BlockedReason, &sc.RedirectsChecked, &queued, &started, &finished, &scanner, &state, &phase, &version, &runErr,
		&runStart, &runFinish)
	if err != nil {
		return Scan{}, fmt.Errorf("read a row: %w", err)
	}
	sc.BlockedWarning = sc.BlockedReason != ""
	if sc.Level, err = job.ParseLevel(level); err != nil {
		return Scan{}, fmt.Errorf("scan %d: %w", sc.ID, err)
	}
	if sc.Route, err = ParseRoute(route); err != nil {
		return Scan{}, fmt.Errorf("scan %d: %w", sc.ID, err)
	}
	if sc.Status, err = ParseStatus(status); err != nil {
		return Scan{}, fmt.Errorf("scan %d: %w", sc.ID, err)
	}
	if err := json.Unmarshal([]byte(urls), &sc.URLs); err != nil {
		return Scan{}, fmt.Errorf("scan %d: decode its URLs: %w", sc.ID, err)
	}
	sc.Hosts = splitHosts(hosts)
	sc.QueuedAt = time.UnixMilli(queued).UTC()
	sc.StartedAt, sc.FinishedAt = timeOf(started), timeOf(finished)
	sc.Runs = []Run{}
	if !scanner.Valid {
		return sc, nil
	}
	run := Run{
		Scanner: scanner.String, Phase: phase.String, Version: version.String, Error: runErr.String,
		StartedAt: timeOf(runStart), FinishedAt: timeOf(runFinish),
	}
	if run.State, err = ParseRunState(state.String); err != nil {
		return Scan{}, fmt.Errorf("scan %d: the %s run: %w", sc.ID, run.Scanner, err)
	}
	sc.Runs = append(sc.Runs, run)
	return sc, nil
}

// finish moves a queued or running scan to st, a status it ends in, and ends
// its open runs, as Finish describes.
func finish(ctx context.Context, tx *sql.Tx, id int64, st Status, errText string, now int64) error {
	err := guarded(ctx, tx, id, `UPDATE scans SET status = ?, error = ?, finished_at = ? WHERE id = ? AND status IN (?, ?)`,
		st.String(), errText, now, id, Queued.String(), Running.String())
	if err != nil {
		return err
	}
	end := RunFailed
	if st == Cancelled {
		end = RunCancelled
	}
	_, err = tx.ExecContext(ctx, `UPDATE scanner_runs SET state = ?, error = ?, finished_at = ?
		WHERE scan_id = ? AND state IN (?, ?)`,
		end.String(), errText, now, id, RunPending.String(), RunRunning.String())
	if err != nil {
		return fmt.Errorf("end the open runs: %w", err)
	}
	return nil
}

// failAll fails every scan q selects, with errText, as finish does, and
// returns their ids in the order q gives them.
func failAll(ctx context.Context, tx *sql.Tx, now int64, errText, q string, args ...any) ([]int64, error) {
	ids, err := scanIDs(ctx, tx, q, args...)
	if err != nil {
		return nil, err
	}
	for _, id := range ids {
		if err := finish(ctx, tx, id, Failed, errText, now); err != nil {
			return nil, fmt.Errorf("fail scan %d: %w", id, err)
		}
	}
	return ids, nil
}

// scanIDs runs q, which selects scan ids, and returns them in its order.
func scanIDs(ctx context.Context, tx *sql.Tx, q string, args ...any) ([]int64, error) {
	rows, err := tx.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("query: %w", err)
	}
	defer rows.Close()
	ids := []int64{}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("read a row: %w", err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read the rows: %w", err)
	}
	return ids, nil
}

// guarded runs q, a write to the scan with id whose WHERE holds the state the
// scan must be in. When it changes no row it says why: ErrNotFound when no
// scan has id, ErrConflict when the scan is in another state.
func guarded(ctx context.Context, tx *sql.Tx, id int64, q string, args ...any) error {
	n, err := rowsChanged(ctx, tx, q, args...)
	if err != nil {
		return err
	}
	if n > 0 {
		return nil
	}
	if err := scanExists(ctx, tx, id); err != nil {
		return err
	}
	return ErrConflict
}

// rowsChanged runs q and returns how many rows it changed.
func rowsChanged(ctx context.Context, tx *sql.Tx, q string, args ...any) (int64, error) {
	res, err := tx.ExecContext(ctx, q, args...)
	if err != nil {
		return 0, fmt.Errorf("write: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("count the rows: %w", err)
	}
	return n, nil
}

// scanExists returns ErrNotFound when no scan has id.
func scanExists(ctx context.Context, tx *sql.Tx, id int64) error {
	var exists bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM scans WHERE id = ?)`, id).Scan(&exists); err != nil {
		return fmt.Errorf("check the scan: %w", err)
	}
	if !exists {
		return ErrNotFound
	}
	return nil
}

// whyRunUnchanged says why a guarded write to the scan's run of scanner
// changed nothing: ErrNotFound when no scan has id, an error of its own when
// the scan has no run of scanner, and ErrConflict when the scan is not
// running or the run has ended.
func whyRunUnchanged(ctx context.Context, tx *sql.Tx, id int64, scanner string) error {
	var scanFound, runFound bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM scans WHERE id = ?),
		EXISTS (SELECT 1 FROM scanner_runs WHERE scan_id = ? AND scanner = ?)`, id, id, scanner).Scan(&scanFound, &runFound)
	switch {
	case err != nil:
		return fmt.Errorf("check the run: %w", err)
	case !scanFound:
		return ErrNotFound
	case !runFound:
		return fmt.Errorf("the scan has no %s run", scanner)
	}
	return ErrConflict
}

// joinHosts is hosts as scans.hosts holds them: sorted, each once and
// comma-joined. Hosts are DNS names and IP literals, which hold no comma.
func joinHosts(hosts []string) string {
	return strings.Join(slices.Compact(slices.Sorted(slices.Values(hosts))), ",")
}

// splitHosts reads scans.hosts back into a list, empty and never nil when
// the scan has no hosts.
func splitHosts(joined string) []string {
	if joined == "" {
		return []string{}
	}
	return strings.Split(joined, ",")
}

// timeOf is the UTC time of a nullable millisecond column, zero when NULL.
func timeOf(ms sql.NullInt64) time.Time {
	if !ms.Valid {
		return time.Time{}
	}
	return time.UnixMilli(ms.Int64).UTC()
}
