package finding

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// queryTimeout bounds each Store call. A write can wait the database's 5 s
// busy timeout for another process's lock, so it leaves room past that.
const queryTimeout = 10 * time.Second

// maxReasonRunes caps a dismissal's reason, counted in runes.
const maxReasonRunes = 500

// badFingerprint is what is wrong with a fingerprint not in Fingerprint's
// form.
const badFingerprint = "the fingerprint is not 64 lowercase hex characters"

// fingerprintForm is Finding.Fingerprint's form, hex SHA-256 in lowercase.
var fingerprintForm = regexp.MustCompile(`^[0-9a-f]{64}$`)

// ErrSiteNotFound means no site has the id a dismissal names. Its message is
// fit to show the owner.
var ErrSiteNotFound = errors.New("no such site")

// Stored is a finding as the store keeps it, with its row id and its
// fingerprint. Its JSON is the finding's with id and fingerprint added.
type Stored struct {
	ID int64 `json:"id"`
	Finding
	Fingerprint string `json:"fingerprint"`
}

// Dismissal is the owner's acceptance of a finding on a site. It names the
// finding by fingerprint, so it holds in every scan of the site that finds
// the same issue. Reason may be empty. CreatedAt is when the fingerprint was
// dismissed, in UTC, and dismissing it again with another reason keeps it.
type Dismissal struct {
	Fingerprint string    `json:"fingerprint"`
	Reason      string    `json:"reason"`
	CreatedAt   time.Time `json:"created_at"`
}

// ValidationError is a dismissal Store refused before writing anything.
// Fields maps each bad field, fingerprint or reason, to what is wrong with
// it.
type ValidationError struct {
	Fields map[string]string
}

// Error names every bad field with its message, in the fields' sorted order.
func (e *ValidationError) Error() string {
	var b strings.Builder
	b.WriteString("invalid dismissal")
	for _, k := range slices.Sorted(maps.Keys(e.Fields)) {
		b.WriteString(", " + k + ": " + e.Fields[k])
	}
	return b.String()
}

// Store keeps each scan's findings in the findings table and each site's
// dismissals in the dismissals table, which it alone writes. It reads the
// sites table only to answer ErrSiteNotFound for a site that does not exist.
//
// A Store is safe for concurrent use.
type Store struct {
	db *sql.DB
}

// NewStore returns the store of the findings and dismissals in db.
func NewStore(db *sql.DB) *Store {
	return &Store{db: db}
}

// Save collapses fs with Collapse and stores the result as the scan's
// findings, in one transaction, so a failure part way stores none of them.
// A finding the store cannot keep, such as one with an unset severity or a
// negative CWE, fails the call, and so does a scan that does not exist. No
// findings is a no-op.
//
// Save is idempotent per scan and fingerprint: a fingerprint the scan has
// already keeps the row stored first, and the new one is dropped. So a retry
// after a crash succeeds, and the scan's findings may be saved one scanner at
// a time, since a fingerprint includes its scanner and two scanners' findings
// never share one.
func (s *Store) Save(ctx context.Context, scanID int64, fs []Finding) error {
	if len(fs) == 0 {
		return nil
	}
	collapsed := Collapse(fs)
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		for i := range collapsed {
			if err := insert(ctx, tx, scanID, &collapsed[i]); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("save the findings of scan %d: %w", scanID, err)
	}
	return nil
}

// ForScan returns the scan's findings in Collapse's order: severity
// descending, then title, then host. A finding's References is nil when it
// has none, and its Locations never is. A scan without findings, or no scan
// with the id, gives an empty list, never nil.
func (s *Store) ForScan(ctx context.Context, scanID int64) ([]Stored, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	rows, err := s.db.QueryContext(ctx, `SELECT id, fingerprint, scanner, rule_id, host, title, severity, confidence,
		cwe, description, solution, refs, locations, location_count, partial
		FROM findings WHERE scan_id = ?`, scanID)
	if err != nil {
		return nil, fmt.Errorf("findings of scan %d: %w", scanID, err)
	}
	defer rows.Close()
	stored := []Stored{}
	for rows.Next() {
		st, err := scanStored(rows)
		if err != nil {
			return nil, fmt.Errorf("findings of scan %d: %w", scanID, err)
		}
		stored = append(stored, st)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("findings of scan %d: read the rows: %w", scanID, err)
	}
	slices.SortFunc(stored, func(a, b Stored) int { return sortOrder(a.Finding, b.Finding) })
	return stored, nil
}

// Dismiss dismisses the finding with fingerprint on the site, with the
// owner's reason. The fingerprint is 64 lowercase hex characters, as
// Fingerprint gives it, and need not be one a stored finding has. The reason
// has the space around it trimmed and is then 0 to 500 characters, counted in
// runes, with no control character but the line break. A bad fingerprint or
// reason is a *ValidationError, and a site that does not exist
// ErrSiteNotFound. Dismissing a dismissed fingerprint again replaces its
// reason and keeps its CreatedAt.
func (s *Store) Dismiss(ctx context.Context, siteID int64, fingerprint, reason string) error {
	reason, err := validateDismissal(fingerprint, reason)
	if err != nil {
		return fmt.Errorf("dismiss on site %d: %w", siteID, err)
	}
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	err = s.inTx(ctx, func(tx *sql.Tx) error {
		if err := siteExists(ctx, tx, siteID); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO dismissals (site_id, fingerprint, reason, created_at) VALUES (?, ?, ?, ?)
			ON CONFLICT (site_id, fingerprint) DO UPDATE SET reason = excluded.reason`,
			siteID, fingerprint, reason, time.Now().UnixMilli())
		if err != nil {
			return fmt.Errorf("upsert: %w", err)
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("dismiss %s on site %d: %w", fingerprint, siteID, err)
	}
	return nil
}

// Undismiss lifts the site's dismissal of fingerprint. A fingerprint the
// site has not dismissed is no error. A fingerprint not in Fingerprint's form
// is a *ValidationError, and a site that does not exist ErrSiteNotFound.
func (s *Store) Undismiss(ctx context.Context, siteID int64, fingerprint string) error {
	if !fingerprintForm.MatchString(fingerprint) {
		return fmt.Errorf("undismiss on site %d: %w", siteID, &ValidationError{Fields: map[string]string{"fingerprint": badFingerprint}})
	}
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		if err := siteExists(ctx, tx, siteID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM dismissals WHERE site_id = ? AND fingerprint = ?`, siteID, fingerprint); err != nil {
			return fmt.Errorf("delete: %w", err)
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("undismiss %s on site %d: %w", fingerprint, siteID, err)
	}
	return nil
}

// Dismissals returns the site's dismissals by fingerprint. A site without
// dismissals, or no site with the id, gives an empty map, never nil.
func (s *Store) Dismissals(ctx context.Context, siteID int64) (map[string]Dismissal, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	rows, err := s.db.QueryContext(ctx, `SELECT fingerprint, reason, created_at FROM dismissals WHERE site_id = ?`, siteID)
	if err != nil {
		return nil, fmt.Errorf("dismissals of site %d: %w", siteID, err)
	}
	defer rows.Close()
	dismissals := make(map[string]Dismissal)
	for rows.Next() {
		var (
			d       Dismissal
			created int64
		)
		if err := rows.Scan(&d.Fingerprint, &d.Reason, &created); err != nil {
			return nil, fmt.Errorf("dismissals of site %d: read a row: %w", siteID, err)
		}
		d.CreatedAt = time.UnixMilli(created).UTC()
		dismissals[d.Fingerprint] = d
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("dismissals of site %d: read the rows: %w", siteID, err)
	}
	return dismissals, nil
}

// inTx runs fn in a transaction and commits it when fn succeeds. Anything
// else rolls it back, so a failed write leaves nothing behind.
func (s *Store) inTx(ctx context.Context, fn func(*sql.Tx) error) (err error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin: %w", err)
	}
	defer func() {
		// After a commit there is nothing left to roll back.
		if rerr := tx.Rollback(); rerr != nil && !errors.Is(rerr, sql.ErrTxDone) {
			err = errors.Join(err, fmt.Errorf("roll back: %w", rerr))
		}
	}()
	if err := fn(tx); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit: %w", err)
	}
	return nil
}

// insert stores f, collapsed already, as a finding of the scan, unless the
// scan has its fingerprint already. References and locations go in as JSON
// arrays, [] when there are none.
func insert(ctx context.Context, tx *sql.Tx, scanID int64, f *Finding) error {
	fp := f.Fingerprint()
	severity, err := f.Severity.MarshalText()
	if err != nil {
		return fmt.Errorf("finding %s: %w", fp, err)
	}
	refs := f.References
	if refs == nil {
		refs = []string{}
	}
	refsJSON, err := json.Marshal(refs)
	if err != nil {
		return fmt.Errorf("finding %s: encode its references: %w", fp, err)
	}
	locations, err := json.Marshal(f.Locations)
	if err != nil {
		return fmt.Errorf("finding %s: encode its locations: %w", fp, err)
	}
	// The JSON goes in as text, since the columns are TEXT in a STRICT table
	// and a []byte would bind as a BLOB.
	_, err = tx.ExecContext(ctx, `INSERT INTO findings (scan_id, fingerprint, scanner, rule_id, host, title, severity,
		confidence, cwe, description, solution, refs, locations, location_count, partial)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (scan_id, fingerprint) DO NOTHING`,
		scanID, fp, f.Scanner, f.RuleID, f.Host, f.Title, string(severity), f.Confidence, f.CWE,
		f.Description, f.Solution, string(refsJSON), string(locations), f.LocationCount, f.Partial)
	if err != nil {
		return fmt.Errorf("insert finding %s: %w", fp, err)
	}
	return nil
}

// scanStored reads the row rows is on, as ForScan selects it.
func scanStored(rows *sql.Rows) (Stored, error) {
	var (
		st                        Stored
		severity, refs, locations string
	)
	err := rows.Scan(&st.ID, &st.Fingerprint, &st.Scanner, &st.RuleID, &st.Host, &st.Title, &severity, &st.Confidence,
		&st.CWE, &st.Description, &st.Solution, &refs, &locations, &st.LocationCount, &st.Partial)
	if err != nil {
		return Stored{}, fmt.Errorf("read a row: %w", err)
	}
	if st.Severity, err = ParseSeverity(severity); err != nil {
		return Stored{}, fmt.Errorf("finding %d: %w", st.ID, err)
	}
	if err := json.Unmarshal([]byte(refs), &st.References); err != nil {
		return Stored{}, fmt.Errorf("finding %d: decode its references: %w", st.ID, err)
	}
	// Collapse keeps a finding's references as the scanner gave them, nil when
	// there were none, and [] decodes as an empty list.
	if len(st.References) == 0 {
		st.References = nil
	}
	if err := json.Unmarshal([]byte(locations), &st.Locations); err != nil {
		return Stored{}, fmt.Errorf("finding %d: decode its locations: %w", st.ID, err)
	}
	return st, nil
}

// validateDismissal checks a dismissal as the owner gave it. It returns the
// reason with the space around it trimmed, or a *ValidationError naming every
// bad field.
func validateDismissal(fingerprint, reason string) (string, error) {
	fields := make(map[string]string)
	if !fingerprintForm.MatchString(fingerprint) {
		fields["fingerprint"] = badFingerprint
	}
	reason = strings.TrimSpace(reason)
	switch {
	case utf8.RuneCountInString(reason) > maxReasonRunes:
		fields["reason"] = "the reason is longer than " + strconv.Itoa(maxReasonRunes) + " characters"
	case strings.ContainsFunc(reason, func(r rune) bool { return r != '\n' && unicode.IsControl(r) }):
		fields["reason"] = "the reason holds a control character other than a line break"
	}
	if len(fields) > 0 {
		return "", &ValidationError{Fields: fields}
	}
	return reason, nil
}

// siteExists returns ErrSiteNotFound when no site has id.
func siteExists(ctx context.Context, tx *sql.Tx, id int64) error {
	var exists bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM sites WHERE id = ?)`, id).Scan(&exists); err != nil {
		return fmt.Errorf("check the site: %w", err)
	}
	if !exists {
		return ErrSiteNotFound
	}
	return nil
}
