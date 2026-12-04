package site_test

import (
	"context"
	"database/sql"
	"errors"
	"maps"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"outrider/internal/platform/db"
	"outrider/internal/site"
)

// activeScans answers HasActive with busy for the sites it names, or fails
// with err.
type activeScans struct {
	busy map[int64]bool
	err  error
}

func (a *activeScans) HasActive(_ context.Context, siteID int64) (bool, error) {
	return a.busy[siteID], a.err
}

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

func newStore(t *testing.T) (*site.Store, *sql.DB, *activeScans) {
	t.Helper()
	d := openDB(t)
	active := &activeScans{busy: map[int64]bool{}}
	return site.NewStore(d, active), d, active
}

func create(t *testing.T, s *site.Store, name string, urls ...string) site.Site {
	t.Helper()
	got, err := s.Create(t.Context(), name, urls)
	if err != nil {
		t.Fatalf("Create(%q, %q): %v", name, urls, err)
	}
	return got
}

func count(t *testing.T, d *sql.DB, query string, args ...any) int {
	t.Helper()
	var n int
	if err := d.QueryRowContext(t.Context(), query, args...).Scan(&n); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	return n
}

func exec(t *testing.T, d *sql.DB, query string, args ...any) {
	t.Helper()
	if _, err := d.ExecContext(t.Context(), query, args...); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
}

func urlsOf(n int) []string {
	urls := make([]string, 0, n)
	for i := range n {
		urls = append(urls, "https://h"+strconv.Itoa(i)+".example/")
	}
	return urls
}

func TestCreateStoresTheSite(t *testing.T) {
	s, _, _ := newStore(t)
	before := time.Now().Add(-time.Millisecond)
	got := create(t, s, "  Shop  ", "https://b.example/x", "https://A.example", "https://a.example/", "http://b.example:8080/")
	after := time.Now()
	want := site.Site{
		ID:   got.ID,
		Name: "Shop",
		// The submitted order, later duplicates dropped.
		URLs:  []string{"https://b.example/x", "https://a.example/", "http://b.example:8080/"},
		Hosts: []string{"a.example", "b.example"},
	}
	if got.ID < 1 || got.Name != want.Name || !slices.Equal(got.URLs, want.URLs) || !slices.Equal(got.Hosts, want.Hosts) {
		t.Fatalf("Create = %+v, want %+v", got, want)
	}
	if got.CreatedAt.Location() != time.UTC || got.CreatedAt.Before(before) || got.CreatedAt.After(after) {
		t.Fatalf("CreatedAt = %v, want UTC between %v and %v", got.CreatedAt, before, after)
	}
	read, err := s.Get(t.Context(), got.ID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if read.ID != got.ID || read.Name != got.Name || !slices.Equal(read.URLs, got.URLs) ||
		!slices.Equal(read.Hosts, got.Hosts) || !read.CreatedAt.Equal(got.CreatedAt) {
		t.Fatalf("Get = %+v, want what Create returned, %+v", read, got)
	}
}

func TestCreateValidates(t *testing.T) {
	cases := []struct {
		name   string
		site   string
		urls   []string
		fields []string
	}{
		{"empty name", "", []string{"https://example.com/"}, []string{"name"}},
		{"blank name", " \t ", []string{"https://example.com/"}, []string{"name"}},
		{"name over 100 characters", strings.Repeat("é", 101), []string{"https://example.com/"}, []string{"name"}},
		{"control character", "Sh\x07op", []string{"https://example.com/"}, []string{"name"}},
		{"line break", "Shop\nOther", []string{"https://example.com/"}, []string{"name"}},
		{"no URLs", "Shop", nil, []string{"urls"}},
		{"21 URLs", "Shop", urlsOf(21), []string{"urls"}},
		{"bad URL", "Shop", []string{"https://example.com/", "ftp://example.com/"}, []string{"urls[1]"}},
		{"index before duplicates go", "Shop", []string{"https://a.example", "https://a.example/", "https://b.example/#x"}, []string{"urls[2]"}},
		{"every bad field", "", []string{"https://", "https://example.com/", "example.com"}, []string{"name", "urls[0]", "urls[2]"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, d, _ := newStore(t)
			_, err := s.Create(t.Context(), tc.site, tc.urls)
			invalid, ok := errors.AsType[*site.ValidationError](err)
			if !ok {
				t.Fatalf("Create = %v, want a *site.ValidationError", err)
			}
			got := slices.Sorted(maps.Keys(invalid.Fields))
			if !slices.Equal(got, tc.fields) {
				t.Fatalf("fields = %v, want %v", invalid.Fields, tc.fields)
			}
			for k, msg := range invalid.Fields {
				if msg == "" {
					t.Fatalf("fields[%s] has no message", k)
				}
			}
			if n := count(t, d, `SELECT count(*) FROM sites`); n != 0 {
				t.Fatalf("%d sites written for a refused site", n)
			}
		})
	}

	// The limits themselves pass: 100 characters counted in runes, and 20
	// URLs.
	s, _, _ := newStore(t)
	create(t, s, strings.Repeat("é", 100), urlsOf(20)...)
}

// TestValidationSaysWhatToDo pins the messages the owner reads beside the
// form's fields. Each says what to change, not what is wrong.
func TestValidationSaysWhatToDo(t *testing.T) {
	cases := []struct {
		site        string
		urls        []string
		field, want string
	}{
		{"", []string{"https://example.com/"}, "name", "enter a name"},
		{strings.Repeat("é", 101), []string{"https://example.com/"}, "name", "shorten the name to 100 characters or fewer"},
		{"Shop\nOther", []string{"https://example.com/"}, "name", "remove line breaks and other control characters from the name"},
		{"Shop", nil, "urls", "add at least one start URL"},
		{"Shop", urlsOf(21), "urls", "enter 20 start URLs or fewer"},
		{"Shop", []string{"https://example.com/", "ftp://example.com/"}, "urls[1]", "start the URL with http:// or https://"},
	}
	s, _, _ := newStore(t)
	for _, tc := range cases {
		_, err := s.Create(t.Context(), tc.site, tc.urls)
		invalid, ok := errors.AsType[*site.ValidationError](err)
		if !ok {
			t.Fatalf("Create(%q) = %v, want a *site.ValidationError", tc.site, err)
		}
		if got := invalid.Fields[tc.field]; got != tc.want {
			t.Errorf("Create(%q) fields[%s] = %q, want %q", tc.site, tc.field, got, tc.want)
		}
	}
}

func TestNameTakenIsCaseInsensitive(t *testing.T) {
	s, _, _ := newStore(t)
	shop := create(t, s, "Shop", "https://shop.example/")
	other := create(t, s, "Other", "https://other.example/")

	for _, name := range []string{"Shop", "SHOP", " shop "} {
		if _, err := s.Create(t.Context(), name, []string{"https://x.example/"}); !errors.Is(err, site.ErrNameTaken) {
			t.Fatalf("Create(%q) = %v, want ErrNameTaken", name, err)
		}
	}
	if _, err := s.Update(t.Context(), other.ID, "shop", other.URLs); !errors.Is(err, site.ErrNameTaken) {
		t.Fatalf("renaming another site to shop = %v, want ErrNameTaken", err)
	}
	// A site's own name in another case is no clash.
	renamed, err := s.Update(t.Context(), shop.ID, "SHOP", shop.URLs)
	if err != nil {
		t.Fatalf("renaming Shop to SHOP: %v", err)
	}
	if renamed.Name != "SHOP" {
		t.Fatalf("Name = %q, want SHOP", renamed.Name)
	}
}

func TestUpdateReplacesURLs(t *testing.T) {
	s, d, _ := newStore(t)
	before := create(t, s, "Shop", "https://a.example/", "https://b.example/")
	got, err := s.Update(t.Context(), before.ID, " Store ", []string{"https://C.example/x", "https://c.example/x"})
	if err != nil {
		t.Fatalf("Update: %v", err)
	}
	if got.ID != before.ID || got.Name != "Store" || !slices.Equal(got.URLs, []string{"https://c.example/x"}) ||
		!slices.Equal(got.Hosts, []string{"c.example"}) || !got.CreatedAt.Equal(before.CreatedAt) {
		t.Fatalf("Update = %+v", got)
	}
	read, err := s.Get(t.Context(), before.ID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if read.Name != "Store" || !slices.Equal(read.URLs, got.URLs) || !read.CreatedAt.Equal(before.CreatedAt) {
		t.Fatalf("Get after Update = %+v", read)
	}
	if n := count(t, d, `SELECT count(*) FROM site_urls WHERE site_id = ? AND position = 0`, before.ID); n != 1 {
		t.Fatalf("%d URLs at position 0, want the one URL left", n)
	}
	if n := count(t, d, `SELECT count(*) FROM site_urls`); n != 1 {
		t.Fatalf("%d URL rows, want 1", n)
	}

	if _, err := s.Update(t.Context(), before.ID+100, "Ghost", []string{"https://a.example/"}); !errors.Is(err, site.ErrNotFound) {
		t.Fatalf("Update of a missing site = %v, want ErrNotFound", err)
	}
	if _, err := s.Update(t.Context(), before.ID, "Store", nil); !isInvalid(err) {
		t.Fatalf("Update without URLs = %v, want a *site.ValidationError", err)
	}
	if read, err := s.Get(t.Context(), before.ID); err != nil || !slices.Equal(read.URLs, got.URLs) {
		t.Fatalf("a refused Update changed the site: %+v, %v", read, err)
	}
}

func TestGetAndList(t *testing.T) {
	s, _, _ := newStore(t)
	list, err := s.List(t.Context())
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if list == nil || len(list) != 0 {
		t.Fatalf("List of no sites = %#v, want an empty list", list)
	}
	if _, err := s.Get(t.Context(), 1); !errors.Is(err, site.ErrNotFound) {
		t.Fatalf("Get of a missing site = %v, want ErrNotFound", err)
	}

	zoo := create(t, s, "zoo", "https://zoo.example/", "https://www.zoo.example/")
	bank := create(t, s, "Bank", "https://bank.example/")
	ant := create(t, s, "ant", "https://ant.example/")
	list, err = s.List(t.Context())
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	// By name, whatever its case.
	want := []site.Site{ant, bank, zoo}
	if len(list) != len(want) {
		t.Fatalf("List = %+v, want %+v", list, want)
	}
	for i := range want {
		if list[i].ID != want[i].ID || list[i].Name != want[i].Name || !slices.Equal(list[i].URLs, want[i].URLs) ||
			!slices.Equal(list[i].Hosts, want[i].Hosts) || !list[i].CreatedAt.Equal(want[i].CreatedAt) {
			t.Fatalf("List[%d] = %+v, want %+v", i, list[i], want[i])
		}
	}
}

func TestDeleteRefusedWhileBusy(t *testing.T) {
	s, _, active := newStore(t)
	shop := create(t, s, "Shop", "https://shop.example/")

	active.busy[shop.ID] = true
	if err := s.Delete(t.Context(), shop.ID); !errors.Is(err, site.ErrBusy) {
		t.Fatalf("Delete while a scan is active = %v, want ErrBusy", err)
	}
	if _, err := s.Get(t.Context(), shop.ID); err != nil {
		t.Fatalf("the busy site is gone: %v", err)
	}

	active.busy[shop.ID] = false
	active.err = errors.New("scans unreadable")
	if err := s.Delete(t.Context(), shop.ID); !errors.Is(err, active.err) {
		t.Fatalf("Delete when the scans cannot be read = %v, want that error", err)
	}
	if _, err := s.Get(t.Context(), shop.ID); err != nil {
		t.Fatalf("the site is gone though its scans could not be read: %v", err)
	}

	active.err = nil
	if err := s.Delete(t.Context(), shop.ID); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := s.Get(t.Context(), shop.ID); !errors.Is(err, site.ErrNotFound) {
		t.Fatalf("Get after Delete = %v, want ErrNotFound", err)
	}
	if err := s.Delete(t.Context(), shop.ID); !errors.Is(err, site.ErrNotFound) {
		t.Fatalf("second Delete = %v, want ErrNotFound", err)
	}
}

func TestDeleteCascades(t *testing.T) {
	s, d, _ := newStore(t)
	gone := create(t, s, "Gone", "https://gone.example/", "https://www.gone.example/")
	kept := create(t, s, "Kept", "https://kept.example/")
	for _, siteID := range []int64{gone.ID, kept.ID} {
		addScan(t, d, siteID)
		exec(t, d, `INSERT INTO dismissals (site_id, fingerprint, created_at) VALUES (?, 'fp', 0)`, siteID)
	}

	if err := s.Delete(t.Context(), gone.ID); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	for _, table := range []struct{ name, query string }{
		{"sites", `SELECT count(*) FROM sites WHERE id = ?`},
		{"site_urls", `SELECT count(*) FROM site_urls WHERE site_id = ?`},
		{"scans", `SELECT count(*) FROM scans WHERE site_id = ?`},
		{"dismissals", `SELECT count(*) FROM dismissals WHERE site_id = ?`},
		{"scanner_runs", `SELECT count(*) FROM scanner_runs JOIN scans ON scans.id = scanner_runs.scan_id WHERE scans.site_id = ?`},
		{"findings", `SELECT count(*) FROM findings JOIN scans ON scans.id = findings.scan_id WHERE scans.site_id = ?`},
		{"refusals", `SELECT count(*) FROM refusals JOIN scans ON scans.id = refusals.scan_id WHERE scans.site_id = ?`},
	} {
		if n := count(t, d, table.query, gone.ID); n != 0 {
			t.Errorf("%d %s rows of the deleted site remain", n, table.name)
		}
		if n := count(t, d, table.query, kept.ID); n == 0 {
			t.Errorf("the other site's %s rows went too", table.name)
		}
	}
	// The children of the deleted site's scans, counted whatever they point at.
	for _, table := range []string{"scanner_runs", "findings", "refusals"} {
		if n := count(t, d, `SELECT count(*) FROM `+table); n != 1 {
			t.Errorf("%d %s rows in all, want the other site's 1", n, table)
		}
	}
}

// addScan inserts a finished scan of the site with a run, a finding and a
// refusal.
func addScan(t *testing.T, d *sql.DB, siteID int64) {
	t.Helper()
	res, err := d.ExecContext(t.Context(), `INSERT INTO scans (site_id, level, has_session, urls, hosts, status, queued_at)
		VALUES (?, 'safe', 0, '[]', '', 'completed', 0)`, siteID)
	if err != nil {
		t.Fatalf("insert scan: %v", err)
	}
	scanID, err := res.LastInsertId()
	if err != nil {
		t.Fatalf("scan id: %v", err)
	}
	exec(t, d, `INSERT INTO scanner_runs (scan_id, scanner, state) VALUES (?, 'zap', 'completed')`, scanID)
	exec(t, d, `INSERT INTO findings (scan_id, fingerprint, scanner, rule_id, host, title, severity, refs, locations, location_count, partial)
		VALUES (?, 'fp', 'zap', '1', 'h', 't', 'low', '[]', '[]', 0, 0)`, scanID)
	exec(t, d, `INSERT INTO refusals (scan_id, host, port, reason) VALUES (?, 'h', 443, 'r')`, scanID)
}

func isInvalid(err error) bool {
	_, ok := errors.AsType[*site.ValidationError](err)
	return ok
}
