package db_test

import (
	"bytes"
	"database/sql"
	"errors"

	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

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

// foreignKeysOn reports whether foreign keys are on for the pool's next query.
func foreignKeysOn(t *testing.T, d *sql.DB) bool {
	t.Helper()
	return count(t, d, `PRAGMA foreign_keys`) == 1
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

func TestInTxCommitsOnlyWhatSucceeds(t *testing.T) {
	d := open(t)
	exec(t, d, `CREATE TABLE t (v INTEGER NOT NULL) STRICT`)
	insert := func(tx *sql.Tx) error {
		_, err := tx.ExecContext(t.Context(), `INSERT INTO t (v) VALUES (1)`)
		return err
	}
	if err := db.InTx(t.Context(), d, insert); err != nil {
		t.Fatalf("InTx: %v", err)
	}
	if n := count(t, d, `SELECT count(*) FROM t`); n != 1 {
		t.Fatalf("%d rows after a committed InTx, want 1", n)
	}
	// fn's error comes back, and what fn wrote before it goes.
	boom := errors.New("boom")
	err := db.InTx(t.Context(), d, func(tx *sql.Tx) error {
		if err := insert(tx); err != nil {
			return err
		}
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatalf("InTx = %v, want fn's error", err)
	}
	if n := count(t, d, `SELECT count(*) FROM t`); n != 1 {
		t.Fatalf("%d rows after a failed InTx, want the 1 committed before", n)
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
	if !foreignKeysOn(t, d) {
		t.Fatal("foreign keys are off on the pool after a migration failed")
	}
}

func TestAConnectionLeftWithForeignKeysOffIsDiscarded(t *testing.T) {
	d := migrated(t)
	conn, err := d.Conn(t.Context())
	if err != nil {
		t.Fatalf("Conn: %v", err)
	}
	// Inside a transaction SQLite ignores PRAGMA foreign_keys without an
	// error, so turning them back on fails silently there.
	if _, err := conn.ExecContext(t.Context(), `PRAGMA foreign_keys = OFF`); err != nil {
		t.Fatalf("foreign keys off: %v", err)
	}
	if _, err := conn.ExecContext(t.Context(), `BEGIN`); err != nil {
		t.Fatalf("BEGIN: %v", err)
	}
	if err := db.RestoreForeignKeys(t.Context(), conn); err == nil {
		t.Fatal("RestoreForeignKeys reported success inside a transaction, where foreign keys stay off")
	}
	// A discarded connection is closed already. One handed back here would
	// serve the query below.
	if err := conn.Close(); err != nil && !errors.Is(err, sql.ErrConnDone) {
		t.Fatalf("Close: %v", err)
	}
	if !foreignKeysOn(t, d) {
		t.Fatal("the pool handed out the connection whose foreign keys are off")
	}
}

// rebuildScans is the rebuild that adding a scan status needs, since SQLite
// cannot alter a CHECK: create the new table, copy, drop the old, rename.
const rebuildScans = `CREATE TABLE scans_new (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    site_id     INTEGER NOT NULL REFERENCES sites (id) ON DELETE CASCADE,
    level       TEXT    NOT NULL CHECK (level IN ('safe', 'attack')),
    has_session INTEGER NOT NULL CHECK (has_session IN (0, 1)),
    urls        TEXT    NOT NULL,
    hosts       TEXT    NOT NULL,
    status      TEXT    NOT NULL
                CHECK (status IN ('queued', 'running', 'paused', 'completed', 'failed', 'cancelled')),
    error       TEXT    NOT NULL DEFAULT '',
    queued_at   INTEGER NOT NULL,
    started_at  INTEGER,
    finished_at INTEGER
) STRICT;
INSERT INTO scans_new SELECT * FROM scans;
DROP TABLE scans;
ALTER TABLE scans_new RENAME TO scans;
CREATE INDEX scans_site_id ON scans (site_id);
`

func TestMigrateRebuildingATableKeepsItsChildren(t *testing.T) {
	d := open(t)
	initSQL, err := os.ReadFile("migrations/0001_init.sql")
	if err != nil {
		t.Fatalf("read the first migration: %v", err)
	}
	first := fstest.MapFS{"0001_init.sql": {Data: initSQL}}
	if err := db.MigrateFS(t.Context(), d, first); err != nil {
		t.Fatalf("MigrateFS 0001: %v", err)
	}
	exec(t, d, `INSERT INTO sites (id, name, created_at) VALUES (1, 'shop', 1)`)
	exec(t, d, `INSERT INTO scans (id, site_id, level, has_session, urls, hosts, status, queued_at)
		VALUES (1, 1, 'safe', 0, '[]', 'shop.example', 'completed', 1)`)
	exec(t, d, `INSERT INTO scanner_runs (scan_id, scanner, state) VALUES (1, 'zap', 'completed')`)
	exec(t, d, `INSERT INTO findings (scan_id, fingerprint, scanner, rule_id, host, title, severity,
		refs, locations, location_count, partial)
		VALUES (1, 'f', 'zap', '10038', 'shop.example', 'CSP', 'medium', '[]', '[]', 0, 0)`)
	exec(t, d, `INSERT INTO refusals (scan_id, host, port, reason) VALUES (1, '10.0.0.1', 443, 'private')`)

	second := fstest.MapFS{
		"0001_init.sql":          {Data: initSQL},
		"0002_rebuild_scans.sql": {Data: []byte(rebuildScans)},
	}
	if err := db.MigrateFS(t.Context(), d, second); err != nil {
		t.Fatalf("MigrateFS 0002: %v", err)
	}
	for _, table := range []string{"scans", "scanner_runs", "findings", "refusals"} {
		if n := count(t, d, `SELECT count(*) FROM `+table); n != 1 {
			t.Errorf("%d rows in %s after scans was rebuilt, want the 1 there before", n, table)
		}
	}
	if !foreignKeysOn(t, d) {
		t.Fatal("foreign keys are off on the pool after a migration committed")
	}
	// The children's REFERENCES scans now name the rebuilt table.
	exec(t, d, `DELETE FROM sites WHERE id = 1`)
	if n := count(t, d, `SELECT count(*) FROM findings`); n != 0 {
		t.Fatalf("%d findings left after their site was deleted from the rebuilt schema", n)
	}
}

// A scan an earlier build stored, before scans had a route, went out from the
// host's own address, and reads as direct once the database is migrated. No
// build before then judged blocks, so it reads as not blocked.
func TestScanFromBeforeRoutesReadsAsDirect(t *testing.T) {
	d := open(t)
	initSQL, err := os.ReadFile("migrations/0001_init.sql")
	if err != nil {
		t.Fatalf("read the first migration: %v", err)
	}
	if err := db.MigrateFS(t.Context(), d, fstest.MapFS{"0001_init.sql": {Data: initSQL}}); err != nil {
		t.Fatalf("MigrateFS 0001: %v", err)
	}
	exec(t, d, `INSERT INTO sites (id, name, created_at) VALUES (1, 'shop', 1)`)
	exec(t, d, `INSERT INTO scans (id, site_id, level, has_session, urls, hosts, status, queued_at)
		VALUES (1, 1, 'safe', 0, '[]', 'shop.example', 'completed', 1)`)
	if err := db.Migrate(t.Context(), d); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	if got := strs(t, d, `SELECT route FROM scans WHERE id = 1`); !slices.Equal(got, []string{"direct"}) {
		t.Fatalf("the earlier scan's route = %v, want direct", got)
	}
	if got := strs(t, d, `SELECT blocked FROM scans WHERE id = 1`); !slices.Equal(got, []string{""}) {
		t.Fatalf("the earlier scan's blocked reason = %q, want none", got)
	}
}

func TestMigrateFailsAMigrationThatLeavesAnOrphan(t *testing.T) {
	d := open(t)
	fsys := fstest.MapFS{
		"0001_tables.sql": {Data: []byte("CREATE TABLE parent (id INTEGER PRIMARY KEY);\n" +
			"CREATE TABLE child (parent_id INTEGER REFERENCES parent (id));\n")},
		// Foreign keys are off while a migration runs, so only the check
		// before its commit can catch a row whose parent is missing.
		"0002_orphan.sql": {Data: []byte("INSERT INTO child (parent_id) VALUES (7);\n")},
	}
	err := db.MigrateFS(t.Context(), d, fsys)
	if err == nil || !strings.Contains(err.Error(), "child") {
		t.Fatalf("MigrateFS = %v, want a failure naming the orphan's table child", err)
	}
	if got := versions(t, d); !slices.Equal(got, []string{"1"}) {
		t.Fatalf("recorded versions = %v, want only 1", got)
	}
	if n := count(t, d, `SELECT count(*) FROM child`); n != 0 {
		t.Fatalf("%d orphan rows outlived the failed migration", n)
	}
	if !foreignKeysOn(t, d) {
		t.Fatal("foreign keys are off on the pool after a migration failed")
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
			"queued_at", "started_at", "finished_at", "route", "blocked", "redirects_checked",
		},
		"scanner_runs": {"scan_id", "scanner", "state", "phase", "version", "error", "started_at", "finished_at"},
		"findings": {
			"id", "scan_id", "fingerprint", "scanner", "rule_id", "host", "title", "severity",
			"confidence", "cwe", "description", "solution", "refs", "locations", "location_count", "partial",
		},
		"dismissals":          {"site_id", "fingerprint", "reason", "created_at"},
		"refusals":            {"scan_id", "host", "port", "reason"},
		"scan_exits":          {"scan_id", "fingerprint", "nickname", "address", "first_seen"},
		"scan_certificates":   {"scan_id", "host", "port", "sha256"},
		"secret_keys":         {"name", "value", "created_at"},
		"spent_confirmations": {"mac", "expires_at"},
		"schema_migrations":   {"version", "applied_at"},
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
		`INSERT INTO scans (site_id, level, has_session, urls, hosts, status, queued_at, route) VALUES (1, 'safe', 0, '[]', '', 'queued', 1, 'onion')`,
		`INSERT INTO scans (site_id, level, has_session, urls, hosts, status, queued_at, route) VALUES (1, 'safe', 0, '[]', '', 'queued', 1, NULL)`,
		`INSERT INTO scans (site_id, level, has_session, urls, hosts, status, queued_at, blocked) VALUES (1, 'safe', 0, '[]', '', 'queued', 1, NULL)`,
		// STRICT: a timestamp bound as text, as the driver binds a time.Time.
		`INSERT INTO scans (site_id, level, has_session, urls, hosts, status, queued_at) VALUES (1, 'safe', 0, '[]', '', 'queued', '2026-12-03 10:00:00')`,
		// A site that does not exist.
		`INSERT INTO scans (site_id, level, has_session, urls, hosts, status, queued_at) VALUES (2, 'safe', 0, '[]', '', 'queued', 1)`,
		`INSERT INTO sites (name, created_at) VALUES ('A', 1)`,
		// A key is 32 bytes, as a blob.
		`INSERT INTO secret_keys (name, value, created_at) VALUES ('short', zeroblob(31), 1)`,
		`INSERT INTO secret_keys (name, value, created_at) VALUES ('text', '0123456789abcdef0123456789abcdef', 1)`,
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
	exec(t, d, `INSERT INTO scan_exits (scan_id, fingerprint, nickname, address, first_seen)
		VALUES (1, 'A1B2C3D4E5F60718293A4B5C6D7E8F9012345678', 'ExitAlpha', '198.51.100.23', 1)`)
	exec(t, d, `INSERT INTO scan_certificates (scan_id, host, port, sha256) VALUES (1, 'shop.example', 443, ?)`,
		strings.Repeat("a", 64))

	exec(t, d, `DELETE FROM sites WHERE id = 1`)
	for _, table := range []string{
		"site_urls", "scans", "scanner_runs", "findings", "dismissals", "refusals", "scan_exits", "scan_certificates",
	} {
		if n := count(t, d, `SELECT count(*) FROM `+table); n != 0 {
			t.Errorf("%d rows left in %s after their site was deleted", n, table)
		}
	}
}

// migratedAt opens the database at path and brings its schema up to date.
// The caller closes it.
func migratedAt(t *testing.T, path string) *sql.DB {
	t.Helper()
	d, err := db.Open(t.Context(), path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if err := db.Migrate(t.Context(), d); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	return d
}

func key(t *testing.T, d *sql.DB, name string) []byte {
	t.Helper()
	k, err := db.Key(t.Context(), d, name)
	if err != nil {
		t.Fatalf("Key(%s): %v", name, err)
	}
	return k
}

func TestKeyIsMadeOnceAndKept(t *testing.T) {
	path := filepath.Join(t.TempDir(), "outrider.db")
	d := migratedAt(t, path)
	first := key(t, d, "mcp-confirm")
	if len(first) != 32 || bytes.Equal(first, make([]byte, 32)) {
		t.Fatalf("Key = %x, want 32 random bytes", first)
	}
	if second := key(t, d, "mcp-confirm"); !bytes.Equal(second, first) {
		t.Fatal("a second Key call made another key")
	}
	if err := d.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	reopened := migratedAt(t, path)
	defer func() {
		if err := reopened.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	}()
	if after := key(t, reopened, "mcp-confirm"); !bytes.Equal(after, first) {
		t.Fatal("the key changed when the database was opened again")
	}
}

func TestKeysDifferByName(t *testing.T) {
	d := migrated(t)
	if bytes.Equal(key(t, d, "a"), key(t, d, "b")) {
		t.Fatal("the keys a and b are the same")
	}
}

// spend is Spend on d, failing the test on an error.
func spend(t *testing.T, d *sql.DB, mac string, expires, prune time.Time) bool {
	t.Helper()
	fresh, err := db.NewSpentConfirmations(d).Spend(t.Context(), mac, expires, prune)
	if err != nil {
		t.Fatalf("Spend(%s): %v", mac, err)
	}
	return fresh
}

func TestSpendCountsAConfirmationOnceAcrossARestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "outrider.db")
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	expires := now.Add(24 * time.Hour)
	d := migratedAt(t, path)
	if !spend(t, d, "mac-a", expires, now) {
		t.Fatal("a confirmation never used was spent already")
	}
	if spend(t, d, "mac-a", expires, now) {
		t.Fatal("a confirmation was spent twice")
	}
	if err := d.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	reopened := migratedAt(t, path)
	defer func() {
		if err := reopened.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	}()
	if spend(t, reopened, "mac-a", expires, now.Add(time.Hour)) {
		t.Fatal("a confirmation spent before the database was opened again was spent again after")
	}
	if !spend(t, reopened, "mac-b", expires, now) {
		t.Fatal("another confirmation was spent already")
	}
}

func TestSpendDropsOnlyExpiredRecords(t *testing.T) {
	d := migrated(t)
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	spend(t, d, "ends-at-11", now.Add(time.Hour), now)
	spend(t, d, "ends-at-12", now.Add(2*time.Hour), now)
	// At 11:00 the first has expired, to the millisecond, and the second has
	// not.
	spend(t, d, "ends-at-13", now.Add(3*time.Hour), now.Add(time.Hour))
	got := strs(t, d, `SELECT mac FROM spent_confirmations ORDER BY mac`)
	if want := []string{"ends-at-12", "ends-at-13"}; !slices.Equal(got, want) {
		t.Fatalf("the records after 11:00 are %v, want %v", got, want)
	}
	if spend(t, d, "ends-at-12", now.Add(2*time.Hour), now.Add(time.Hour)) {
		t.Fatal("a record that had not expired was dropped")
	}
}
