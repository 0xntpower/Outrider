package finding_test

import (
	"database/sql"
	"encoding/json"
	"errors"
	"maps"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"outrider/internal/finding"
	"outrider/internal/platform/db"
)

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

func newStore(t *testing.T) (*finding.Store, *sql.DB) {
	t.Helper()
	d := openDB(t)
	return finding.NewStore(d), d
}

// insertID runs an INSERT and returns the id of the row it added.
func insertID(t *testing.T, d *sql.DB, query string, args ...any) int64 {
	t.Helper()
	res, err := d.ExecContext(t.Context(), query, args...)
	if err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		t.Fatalf("%s: read the id: %v", query, err)
	}
	return id
}

// addSite inserts a site by raw SQL, since package site owns the table.
func addSite(t *testing.T, d *sql.DB, name string) int64 {
	t.Helper()
	return insertID(t, d, `INSERT INTO sites (name, created_at) VALUES (?, 0)`, name)
}

// addScan inserts a finished scan of the site by raw SQL, since package scan
// owns the table.
func addScan(t *testing.T, d *sql.DB, siteID int64) int64 {
	t.Helper()
	return insertID(t, d, `INSERT INTO scans (site_id, level, has_session, urls, hosts, status, queued_at)
		VALUES (?, 'safe', 0, '[]', '', 'completed', 0)`, siteID)
}

func count(t *testing.T, d *sql.DB, query string, args ...any) int {
	t.Helper()
	var n int
	if err := d.QueryRowContext(t.Context(), query, args...).Scan(&n); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	return n
}

func save(t *testing.T, s *finding.Store, scanID int64, fs []finding.Finding) {
	t.Helper()
	if err := s.Save(t.Context(), scanID, fs); err != nil {
		t.Fatalf("Save: %v", err)
	}
}

func forScan(t *testing.T, s *finding.Store, scanID int64) []finding.Stored {
	t.Helper()
	got, err := s.ForScan(t.Context(), scanID)
	if err != nil {
		t.Fatalf("ForScan: %v", err)
	}
	return got
}

func dismissals(t *testing.T, s *finding.Store, siteID int64) map[string]finding.Dismissal {
	t.Helper()
	got, err := s.Dismissals(t.Context(), siteID)
	if err != nil {
		t.Fatalf("Dismissals: %v", err)
	}
	return got
}

// sample holds a finding at each severity, with every field set on some, and
// two hits of one rule on one host spelled two ways, which Collapse merges.
func sample() []finding.Finding {
	return []finding.Finding{
		{
			Scanner: "zap", RuleID: "10020", Host: "Shop.example", Title: "Missing anti-clickjacking header",
			Severity: finding.Medium, Confidence: "medium", CWE: 1021, Description: "No X-Frame-Options header.",
			Solution: "Send X-Frame-Options or a frame-ancestors policy.", References: []string{"https://example.org/xfo"},
			Locations: []finding.Location{{URL: "https://shop.example/", Method: "GET", Evidence: "none"}}, LocationCount: 1,
		},
		{
			Scanner: "zap", RuleID: "10020", Host: "shop.example.", Title: "Missing anti-clickjacking header",
			Severity: finding.Medium, Locations: []finding.Location{{URL: "https://shop.example/cart", Method: "GET"}},
			LocationCount: 1, Partial: true,
		},
		{
			Scanner: "nuclei", RuleID: "git-config", Host: "shop.example", Title: "Exposed .git/config", Severity: finding.Critical,
			Locations: []finding.Location{{URL: "https://shop.example/.git/config"}}, LocationCount: 1,
		},
		{Scanner: "testssl", RuleID: "BREACH", Host: "shop.example", Title: "BREACH", Severity: finding.High, CWE: 310},
		{
			Scanner: "zap", RuleID: "10036", Host: "shop.example", Title: "Server leaks its version", Severity: finding.Low,
			Locations: []finding.Location{{URL: "https://shop.example/", Param: "Server"}}, LocationCount: 1,
		},
		{Scanner: "nuclei", RuleID: "tech-detect", Host: "shop.example", Title: "Technology detected", Severity: finding.Info},
	}
}

func TestSaveCollapsesAndRoundTrips(t *testing.T) {
	s, d := newStore(t)
	shop := addSite(t, d, "Shop")
	scanID := addScan(t, d, shop)
	other := addScan(t, d, shop)
	in := sample()
	// Two calls, as the worker may make one per scanner, the least severe
	// first, so the order ForScan returns is not the order of the inserts.
	save(t, s, scanID, in[4:])
	save(t, s, scanID, in[:4])
	save(t, s, other, in[2:3])

	got := forScan(t, s, scanID)
	want := finding.Collapse(in)
	if len(got) != len(want) {
		t.Fatalf("ForScan returned %d findings, want the %d Collapse makes: %+v", len(got), len(want), got)
	}
	ids := make(map[int64]bool, len(got))
	for i := range want {
		if got[i].ID < 1 || ids[got[i].ID] {
			t.Fatalf("ForScan[%d] has id %d, want a positive id of its own", i, got[i].ID)
		}
		ids[got[i].ID] = true
		if got[i].Fingerprint != want[i].Fingerprint() {
			t.Fatalf("ForScan[%d].Fingerprint = %s, want %s", i, got[i].Fingerprint, want[i].Fingerprint())
		}
		if !reflect.DeepEqual(got[i].Finding, want[i]) {
			t.Fatalf("ForScan[%d] = %#v, want %#v", i, got[i].Finding, want[i])
		}
	}

	// Every severity went through the severity column and came back.
	severities := make(map[finding.Severity]bool, len(got))
	for i := range got {
		severities[got[i].Severity] = true
	}
	for _, sev := range []finding.Severity{finding.Info, finding.Low, finding.Medium, finding.High, finding.Critical} {
		if !severities[sev] {
			t.Errorf("no finding came back with severity %v", sev)
		}
	}

	// The two hits of one rule are one row, on the normalized host.
	merged := got[2]
	if merged.RuleID != "10020" || merged.Host != "shop.example" || merged.LocationCount != 2 || len(merged.Locations) != 2 || !merged.Partial {
		t.Fatalf("the merged finding is %+v", merged)
	}
	if n := count(t, d, `SELECT count(*) FROM findings WHERE scan_id = ?`, scanID); n != len(want) {
		t.Fatalf("%d rows for the scan, want %d", n, len(want))
	}
	// Absent references and locations are stored as [], never as null.
	if n := count(t, d, `SELECT count(*) FROM findings WHERE scan_id = ? AND refs = '[]'`, scanID); n != 4 {
		t.Fatalf("%d rows with refs [], want the 4 without references", n)
	}
	if n := count(t, d, `SELECT count(*) FROM findings WHERE scan_id = ? AND locations = '[]'`, scanID); n != 2 {
		t.Fatalf("%d rows with locations [], want the 2 without locations", n)
	}

	// Another scan's findings stay its own.
	if mine := forScan(t, s, other); len(mine) != 1 || mine[0].RuleID != "git-config" || ids[mine[0].ID] {
		t.Fatalf("ForScan of the other scan = %+v, want its one finding", mine)
	}
	if none := forScan(t, s, addScan(t, d, shop)); none == nil || len(none) != 0 {
		t.Fatalf("ForScan of a scan without findings = %#v, want an empty list", none)
	}

	// The JSON is the finding's with id and fingerprint beside it.
	raw, err := json.Marshal(got[0])
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	for _, key := range []string{`"id":`, `"fingerprint":"` + got[0].Fingerprint + `"`, `"scanner":"nuclei"`, `"severity":"critical"`, `"locations":[`} {
		if !strings.Contains(string(raw), key) {
			t.Fatalf("stored finding JSON %s has no %s", raw, key)
		}
	}
	if strings.Contains(string(raw), `"Finding"`) {
		t.Fatalf("stored finding JSON %s nests the finding", raw)
	}
}

func TestSaveIsIdempotent(t *testing.T) {
	s, d := newStore(t)
	scanID := addScan(t, d, addSite(t, d, "Shop"))
	in := sample()
	save(t, s, scanID, in)
	first := forScan(t, s, scanID)

	// A retry after a crash, then a changed finding with a fingerprint the
	// scan has: the rows stored first stay as they were.
	save(t, s, scanID, in)
	changed := in[2]
	changed.Title = "Something else"
	changed.Severity = finding.Low
	save(t, s, scanID, []finding.Finding{changed})
	if again := forScan(t, s, scanID); !reflect.DeepEqual(again, first) {
		t.Fatalf("after saving again, ForScan = %+v, want the first rows %+v", again, first)
	}

	// No findings is a no-op, even for a scan that does not exist, while
	// findings for one fail.
	for _, fs := range [][]finding.Finding{nil, {}} {
		if err := s.Save(t.Context(), scanID+100, fs); err != nil {
			t.Fatalf("Save(%#v) = %v, want nil", fs, err)
		}
	}
	if err := s.Save(t.Context(), scanID+100, in); err == nil {
		t.Fatal("Save of findings for a scan that does not exist succeeded")
	}
}

func TestSaveIsAtomic(t *testing.T) {
	valid := finding.Finding{Scanner: "zap", RuleID: "1", Host: "shop.example", Title: "Valid", Severity: finding.High}
	cases := []struct {
		name string
		bad  finding.Finding
	}{
		{"negative CWE", finding.Finding{Scanner: "zap", RuleID: "2", Host: "shop.example", Title: "Bad", Severity: finding.Low, CWE: -1}},
		{"unset severity", finding.Finding{Scanner: "zap", RuleID: "3", Host: "shop.example", Title: "Bad"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, d := newStore(t)
			scanID := addScan(t, d, addSite(t, d, "Shop"))
			// Collapse puts the valid finding first, so Save fails part way.
			if err := s.Save(t.Context(), scanID, []finding.Finding{tc.bad, valid}); err == nil {
				t.Fatal("Save accepted a finding the findings table refuses")
			}
			if n := count(t, d, `SELECT count(*) FROM findings`); n != 0 {
				t.Fatalf("a failed Save left %d rows, want none", n)
			}
			// Nothing of the failed transaction lingers.
			save(t, s, scanID, []finding.Finding{valid})
			if n := count(t, d, `SELECT count(*) FROM findings`); n != 1 {
				t.Fatalf("%d rows after a good Save, want 1", n)
			}
		})
	}
}

func TestDismissalsAreSticky(t *testing.T) {
	s, d := newStore(t)
	shop := addSite(t, d, "Shop")
	other := addSite(t, d, "Other")
	f := sample()[2]
	fp := f.Fingerprint()

	if got := dismissals(t, s, shop); got == nil || len(got) != 0 {
		t.Fatalf("Dismissals of a site with none = %#v, want an empty map", got)
	}

	before := time.Now().Add(-time.Millisecond)
	if err := s.Dismiss(t.Context(), shop, fp, "  served on purpose  "); err != nil {
		t.Fatalf("Dismiss: %v", err)
	}
	after := time.Now()
	got := dismissals(t, s, shop)
	first, ok := got[fp]
	if len(got) != 1 || !ok || first.Fingerprint != fp || first.Reason != "served on purpose" {
		t.Fatalf("Dismissals = %+v, want %s with its reason trimmed", got, fp)
	}
	if first.CreatedAt.Location() != time.UTC || first.CreatedAt.Before(before) || first.CreatedAt.After(after) {
		t.Fatalf("CreatedAt = %v, want UTC between %v and %v", first.CreatedAt, before, after)
	}
	if mine := dismissals(t, s, other); len(mine) != 0 {
		t.Fatalf("the other site has dismissals %+v, want none", mine)
	}

	// The dismissal holds for the fingerprint in each later scan of the site.
	for range 2 {
		scanID := addScan(t, d, shop)
		save(t, s, scanID, []finding.Finding{f})
		if _, ok := dismissals(t, s, shop)[forScan(t, s, scanID)[0].Fingerprint]; !ok {
			t.Fatal("the stored finding's fingerprint is not among the site's dismissals")
		}
	}

	// Dismissing again replaces the reason and keeps when it was made.
	if _, err := d.ExecContext(t.Context(), `UPDATE dismissals SET created_at = 1000`); err != nil {
		t.Fatalf("age the dismissal: %v", err)
	}
	if err := s.Dismiss(t.Context(), shop, fp, "accepted\nuntil the next release"); err != nil {
		t.Fatalf("Dismiss again: %v", err)
	}
	second := dismissals(t, s, shop)[fp]
	if second.Reason != "accepted\nuntil the next release" || !second.CreatedAt.Equal(time.UnixMilli(1000)) {
		t.Fatalf("after dismissing again = %+v, want the new reason and CreatedAt kept", second)
	}

	// A fingerprint no stored finding has, without a reason.
	unseen := strings.Repeat("0", 64)
	if err := s.Dismiss(t.Context(), shop, unseen, ""); err != nil {
		t.Fatalf("Dismiss of an unseen fingerprint: %v", err)
	}

	// Undismiss lifts one, and lifting it again is no error.
	for range 2 {
		if err := s.Undismiss(t.Context(), shop, fp); err != nil {
			t.Fatalf("Undismiss: %v", err)
		}
		got = dismissals(t, s, shop)
		if _, ok := got[fp]; ok || len(got) != 1 || got[unseen].Reason != "" {
			t.Fatalf("after Undismiss, Dismissals = %+v, want only %s", got, unseen)
		}
	}

	// A site that does not exist.
	missing := other + 100
	if err := s.Dismiss(t.Context(), missing, fp, ""); !errors.Is(err, finding.ErrSiteNotFound) {
		t.Fatalf("Dismiss on a missing site = %v, want ErrSiteNotFound", err)
	}
	if err := s.Undismiss(t.Context(), missing, fp); !errors.Is(err, finding.ErrSiteNotFound) {
		t.Fatalf("Undismiss on a missing site = %v, want ErrSiteNotFound", err)
	}
	if got := dismissals(t, s, missing); got == nil || len(got) != 0 {
		t.Fatalf("Dismissals of a missing site = %#v, want an empty map", got)
	}
}

func TestDismissValidates(t *testing.T) {
	s, d := newStore(t)
	shop := addSite(t, d, "Shop")
	fp := strings.Repeat("ab", 32)
	cases := []struct {
		name, fingerprint, reason string
		fields                    []string
	}{
		{"empty fingerprint", "", "", []string{"fingerprint"}},
		{"63 characters", fp[1:], "", []string{"fingerprint"}},
		{"65 characters", fp + "a", "", []string{"fingerprint"}},
		{"uppercase", strings.ToUpper(fp), "", []string{"fingerprint"}},
		{"not hex", strings.Repeat("g", 64), "", []string{"fingerprint"}},
		{"space around the fingerprint", " " + fp, "", []string{"fingerprint"}},
		{"reason over 500 characters", fp, strings.Repeat("é", 501), []string{"reason"}},
		{"bell", fp, "a\x07b", []string{"reason"}},
		{"tab", fp, "a\tb", []string{"reason"}},
		{"carriage return", fp, "a\r\nb", []string{"reason"}},
		{"both", "", "a\x00b", []string{"fingerprint", "reason"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			wantInvalid(t, "Dismiss", s.Dismiss(t.Context(), shop, tc.fingerprint, tc.reason), tc.fields)
			if slices.Contains(tc.fields, "fingerprint") {
				wantInvalid(t, "Undismiss", s.Undismiss(t.Context(), shop, tc.fingerprint), []string{"fingerprint"})
			}
		})
	}
	if n := count(t, d, `SELECT count(*) FROM dismissals`); n != 0 {
		t.Fatalf("%d dismissals written for refused ones", n)
	}
	// Validation comes first, so a missing site does not hide a bad fingerprint.
	wantInvalid(t, "Dismiss on a missing site", s.Dismiss(t.Context(), shop+100, "", ""), []string{"fingerprint"})

	// The limits pass: 500 characters, counted in runes once the space around
	// them is trimmed, and a line break inside.
	limit := strings.Repeat("é", 500)
	for _, reason := range []string{" \n" + limit + "\n ", "one\ntwo"} {
		if err := s.Dismiss(t.Context(), shop, fp, reason); err != nil {
			t.Fatalf("Dismiss with reason %q: %v", reason, err)
		}
		if got, want := dismissals(t, s, shop)[fp].Reason, strings.TrimSpace(reason); got != want {
			t.Fatalf("reason = %q, want %q", got, want)
		}
	}
}

// wantInvalid fails the test unless err is a *finding.ValidationError naming
// exactly fields, each with a message.
func wantInvalid(t *testing.T, call string, err error, fields []string) {
	t.Helper()
	invalid, ok := errors.AsType[*finding.ValidationError](err)
	if !ok {
		t.Fatalf("%s = %v, want a *finding.ValidationError", call, err)
	}
	if got := slices.Sorted(maps.Keys(invalid.Fields)); !slices.Equal(got, fields) {
		t.Fatalf("%s fields = %v, want %v", call, invalid.Fields, fields)
	}
	for k, msg := range invalid.Fields {
		if msg == "" {
			t.Fatalf("%s fields[%s] has no message", call, k)
		}
	}
}
