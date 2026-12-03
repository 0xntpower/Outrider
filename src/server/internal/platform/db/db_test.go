package db_test

import (
	"database/sql"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"outrider/internal/platform/db"
)

// open opens a database in a fresh temporary directory and closes it when
// the test ends.
func open(t *testing.T) *sql.DB {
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
	return d
}

func migrated(t *testing.T) *sql.DB {
	t.Helper()
	d := open(t)
	if err := db.Migrate(t.Context(), d); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	return d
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

// strs is the single text column every row of query returns.
func strs(t *testing.T, d *sql.DB, query string, args ...any) []string {
	t.Helper()
	rows, err := d.QueryContext(t.Context(), query, args...)
	if err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatalf("%s: %v", query, err)
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	return out
}

func versions(t *testing.T, d *sql.DB) []string {
	t.Helper()
	return strs(t, d, `SELECT version FROM schema_migrations ORDER BY version`)
}

func hasTable(t *testing.T, d *sql.DB, name string) bool {
	t.Helper()
	return count(t, d, `SELECT count(*) FROM sqlite_schema WHERE type = 'table' AND name = ?`, name) == 1
}

func TestOpenEnablesForeignKeysAndWAL(t *testing.T) {
	d := open(t)
	if got := d.Stats().MaxOpenConnections; got != 1 {
		t.Fatalf("MaxOpenConnections = %d, want 1", got)
	}
	// With no idle connection kept, every query below runs on a connection
	// opened for it, never on the one Open checked, so the pragmas must hold
	// on each connection the pool opens.
	d.SetMaxIdleConns(0)
	for range 2 {
		for _, p := range []struct{ pragma, want string }{
			{"foreign_keys", "1"},
			{"journal_mode", "wal"},
			{"busy_timeout", "5000"},
		} {
			var got string
			if err := d.QueryRowContext(t.Context(), "PRAGMA "+p.pragma).Scan(&got); err != nil {
				t.Fatalf("PRAGMA %s: %v", p.pragma, err)
			}
			if got != p.want {
				t.Fatalf("PRAGMA %s = %s on a fresh connection, want %s", p.pragma, got, p.want)
			}
		}
	}
	if d.Stats().MaxIdleClosed == 0 {
		t.Fatal("no connection was closed, so no query ran on a fresh one")
	}
}

func TestOpenUsesThePathAsGiven(t *testing.T) {
	// A file: URI gives each of these a meaning, and none may change the name.
	path := filepath.Join(t.TempDir(), "a b?c#d%41.db")
	d, err := db.Open(t.Context(), path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if err := d.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("the database is not at %q: %v", path, err)
	}
}

func TestOpenFailsWhereTheFileCannotBeCreated(t *testing.T) {
	_, err := db.Open(t.Context(), filepath.Join(t.TempDir(), "missing", "outrider.db"))
	if err == nil {
		t.Fatal("Open succeeded in a directory that does not exist")
	}
}

func TestMigrateIsIdempotent(t *testing.T) {
	d := migrated(t)
	first := versions(t, d)
	if len(first) == 0 || first[0] != "1" {
		t.Fatalf("versions after Migrate = %v, want 1 first", first)
	}
	exec(t, d, `INSERT INTO sites (name, created_at) VALUES ('kept', 1)`)

	if err := db.Migrate(t.Context(), d); err != nil {
		t.Fatalf("second Migrate: %v", err)
	}
	if got := versions(t, d); !slices.Equal(got, first) {
		t.Fatalf("versions after a second Migrate = %v, want %v", got, first)
	}
	if n := count(t, d, `SELECT count(*) FROM sites`); n != 1 {
		t.Fatalf("%d sites after a second Migrate, want the 1 already there", n)
	}
}

func TestMigrateRollsBackABrokenMigration(t *testing.T) {
	d := open(t)
	fsys := fstest.MapFS{
		"0001_first.sql": {Data: []byte("CREATE TABLE first (id INTEGER);\n")},
		// The first statement succeeds and the second fails.
		"0002_broken.sql": {Data: []byte("CREATE TABLE half (id INTEGER);\nINSERT INTO missing VALUES (1);\n")},
	}
	err := db.MigrateFS(t.Context(), d, fsys)
	if err == nil || !strings.Contains(err.Error(), "0002_broken.sql") {
		t.Fatalf("MigrateFS = %v, want the error of 0002_broken.sql", err)
	}
	if hasTable(t, d, "half") {
		t.Fatal("the broken migration's first statement outlived its failure")
	}
	if got := versions(t, d); !slices.Equal(got, []string{"1"}) {
		t.Fatalf("recorded versions = %v, want only 1", got)
	}
	if !hasTable(t, d, "first") {
		t.Fatal("migration 1, which committed before 2 failed, was undone")
	}
}

func TestMigrateRefusesADatabaseFromANewerBuild(t *testing.T) {
	d := migrated(t)
	exec(t, d, `INSERT INTO schema_migrations (version, applied_at) VALUES (9999, 1)`)
	err := db.Migrate(t.Context(), d)
	if err == nil || !strings.Contains(err.Error(), "9999") {
		t.Fatalf("Migrate = %v, want a refusal naming version 9999", err)
	}
}

func TestMigrateRefusesTwoMigrationsWithOneVersion(t *testing.T) {
	d := open(t)
	fsys := fstest.MapFS{
		"0001_a.sql": {Data: []byte("CREATE TABLE a (id INTEGER);\n")},
		"0001_b.sql": {Data: []byte("CREATE TABLE b (id INTEGER);\n")},
	}
	if err := db.MigrateFS(t.Context(), d, fsys); err == nil {
		t.Fatal("MigrateFS applied two migrations that share version 1")
	}
	if hasTable(t, d, "a") || hasTable(t, d, "b") {
		t.Fatal("a migration ran although the set was refused")
	}
}

func TestSchemaHasEveryTable(t *testing.T) {
	d := migrated(t)
	want := map[string][]string{
		"sites":     {"id", "name", "created_at"},
		"site_urls": {"site_id", "position", "url"},
		"scans": {
			"id", "site_id", "level", "has_session", "urls", "hosts", "status", "error",
			"queued_at", "started_at", "finished_at",
		},
		"scanner_runs": {"scan_id", "scanner", "state", "phase", "version", "error", "started_at", "finished_at"},
		"findings": {
			"id", "scan_id", "fingerprint", "scanner", "rule_id", "host", "title", "severity",
			"confidence", "cwe", "description", "solution", "refs", "locations", "location_count", "partial",
		},
		"dismissals":        {"site_id", "fingerprint", "reason", "created_at"},
		"refusals":          {"scan_id", "host", "port", "reason"},
		"schema_migrations": {"version", "applied_at"},
	}
	tables := strs(t, d, `SELECT name FROM sqlite_schema WHERE type = 'table' AND name NOT LIKE 'sqlite!_%' ESCAPE '!' ORDER BY name`)
	names := make([]string, 0, len(want))
	for name := range want {
		names = append(names, name)
	}
	slices.Sort(names)
	if !slices.Equal(tables, names) {
		t.Fatalf("tables = %v, want %v", tables, names)
	}
	for table, columns := range want {
		if got := strs(t, d, `SELECT name FROM pragma_table_info(?) ORDER BY cid`, table); !slices.Equal(got, columns) {
			t.Errorf("%s columns = %v, want %v", table, got, columns)
		}
	}
}

func TestSchemaRefusesTextOutsideItsForms(t *testing.T) {
	d := migrated(t)
	exec(t, d, `INSERT INTO sites (id, name, created_at) VALUES (1, 'a', 1)`)
	for _, insert := range []string{
		`INSERT INTO scans (site_id, level, has_session, urls, hosts, status, queued_at) VALUES (1, 'loud', 0, '[]', '', 'queued', 1)`,
		`INSERT INTO scans (site_id, level, has_session, urls, hosts, status, queued_at) VALUES (1, 'safe', 0, '[]', '', 'paused', 1)`,
		`INSERT INTO scans (site_id, level, has_session, urls, hosts, status, queued_at) VALUES (1, 'safe', 2, '[]', '', 'queued', 1)`,
		// STRICT: a timestamp bound as text, as the driver binds a time.Time.
		`INSERT INTO scans (site_id, level, has_session, urls, hosts, status, queued_at) VALUES (1, 'safe', 0, '[]', '', 'queued', '2026-12-03 10:00:00')`,
		// A site that does not exist.
		`INSERT INTO scans (site_id, level, has_session, urls, hosts, status, queued_at) VALUES (2, 'safe', 0, '[]', '', 'queued', 1)`,
		`INSERT INTO sites (name, created_at) VALUES ('A', 1)`,
	} {
		if _, err := d.ExecContext(t.Context(), insert); err == nil {
			t.Errorf("the schema accepted %s", insert)
		}
	}
}

func TestDeletingASiteDeletesEverythingUnderIt(t *testing.T) {
	d := migrated(t)
	exec(t, d, `INSERT INTO sites (id, name, created_at) VALUES (1, 'shop', 1)`)
	exec(t, d, `INSERT INTO site_urls (site_id, position, url) VALUES (1, 0, 'https://shop.example/')`)
	exec(t, d, `INSERT INTO scans (id, site_id, level, has_session, urls, hosts, status, queued_at)
		VALUES (1, 1, 'safe', 0, '["https://shop.example/"]', 'shop.example', 'completed', 1)`)
	exec(t, d, `INSERT INTO scanner_runs (scan_id, scanner, state) VALUES (1, 'zap', 'timed_out')`)
	exec(t, d, `INSERT INTO findings (scan_id, fingerprint, scanner, rule_id, host, title, severity,
		refs, locations, location_count, partial)
		VALUES (1, 'f', 'zap', '10038', 'shop.example', 'CSP', 'medium', '[]', '[]', 0, 0)`)
	exec(t, d, `INSERT INTO dismissals (site_id, fingerprint, created_at) VALUES (1, 'f', 1)`)
	exec(t, d, `INSERT INTO refusals (scan_id, host, port, reason) VALUES (1, '10.0.0.1', 443, 'private')`)

	exec(t, d, `DELETE FROM sites WHERE id = 1`)
	for _, table := range []string{"site_urls", "scans", "scanner_runs", "findings", "dismissals", "refusals"} {
		if n := count(t, d, `SELECT count(*) FROM `+table); n != 0 {
			t.Errorf("%d rows left in %s after their site was deleted", n, table)
		}
	}
}
