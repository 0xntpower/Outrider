// Package db opens Outrider's SQLite database and keeps its schema current.
// The schema is the migrations in migrations/, embedded in the binary and
// applied in version order when the server starts.
//
// Every store that writes the tables follows these conventions:
//
//   - A timestamp (created_at, queued_at, started_at, finished_at,
//     first_seen, applied_at, expires_at) is INTEGER Unix milliseconds, UTC.
//     Bind the int64 of time.Time.UnixMilli, never a time.Time, which the
//     driver would bind as text. started_at and finished_at are NULL until
//     the moment they name is reached, and the others are NOT NULL.
//   - Every table is STRICT, so a value of the wrong type is refused instead
//     of stored as it came.
//   - scans.status holds queued, running, completed, failed or cancelled,
//     scanner_runs.state holds pending, running, completed, failed, cancelled
//     or timed_out, scans.level holds job.Level's text form, scans.route
//     direct or tor, and findings.severity holds finding.Severity's. CHECK
//     constraints refuse any other text.
//   - A boolean (scans.has_session, findings.partial) is INTEGER 0 or 1.
//   - Text that can be absent (an error, a phase, a version, a reason, a
//     finding's confidence, description and solution, an exit's nickname and
//     address) is NOT NULL and empty when absent, and findings.cwe is 0 when
//     the finding names no CWE.
//   - scans.urls is a JSON array of the scan's start URLs and scans.hosts its
//     hosts, sorted and comma-joined, both as they were when the scan was
//     queued. findings.refs (Finding.References, renamed because REFERENCES
//     is an SQL keyword) and findings.locations are JSON arrays.
//   - site_urls.position is the URL's index in its site's list, from 0.
//   - No column holds a session's header values. scans.has_session records
//     only that the scan had a session.
//   - secret_keys.value holds a secret the server makes for itself, never
//     logged and never in an answer.
//   - spent_confirmations holds the MAC of each confirmation a call has used,
//     at least until it expires (see SpentConfirmations).
//   - A child row goes with its parent: deleting a site deletes its URLs,
//     scans and dismissals, and deleting a scan deletes its runs, findings,
//     refusals, exits and certificates.
//   - Ids are AUTOINCREMENT and never reused, so a deleted scan's id never
//     comes to name a later scan in a link, a log line or egress's refusal
//     log.
//
// A schema change is the next NNNN_name.sql in migrations/, and a migration
// that has shipped is never edited. Each runs in one transaction with foreign
// keys off, so it can rebuild a table the way SQLite's ALTER TABLE page
// describes (create the new table, copy the rows, drop the old one, rename
// the new one to the old name) without the drop deleting the old table's
// children through ON DELETE CASCADE. PRAGMA foreign_key_check must find no
// row pointing at a missing parent before the migration commits, and foreign
// keys are back on before the connection returns to the pool, whether the
// migration committed or failed. A migration cannot change foreign_keys or
// journal_mode itself, since SQLite changes neither inside a transaction.
//
// The pool holds one connection. Inside a transaction use only the *sql.Tx:
// a call on the *sql.DB waits for the connection the transaction holds until
// the call's context ends.
package db

import (
	"cmp"
	"context"
	"crypto/rand"
	"database/sql"
	"database/sql/driver"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net/url"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	// The pure-Go driver, registered as "sqlite": the binaries are built with
	// CGO off.
	_ "modernc.org/sqlite"
)

// pragmas are the DSN parameters the driver applies to every connection it
// opens, so a connection the pool opens later has them too, not only the
// first. The pool's one connection never waits on itself, so the busy
// timeout covers another process holding the write lock, such as an
// operator's sqlite3 shell or a backup.
const pragmas = "_busy_timeout=5000&_foreign_keys=1&_journal_mode=WAL"

const (
	// openTimeout bounds Open's first connection, which creates the file and
	// switches it to WAL.
	openTimeout = 10 * time.Second
	// migrateTimeout bounds a whole Migrate. Today's migrations take
	// milliseconds, so one still running after a minute is hung. A migration
	// that rewrites a large table raises it.
	migrateTimeout = time.Minute
	// restoreTimeout bounds turning foreign keys back on after a migration.
	// It runs on a context of its own, so a migration cut off by its deadline
	// or a signal still leaves them on.
	restoreTimeout = 5 * time.Second
	// keyTimeout bounds a Key call. Its write can wait the 5 s busy timeout
	// for another process's lock, so it leaves room past that.
	keyTimeout = 10 * time.Second
)

// keyLen is the size of a key Key makes, the full strength of an
// HMAC-SHA256 key.
const keyLen = 32

//go:embed migrations/*.sql
var embedded embed.FS

// Open opens the SQLite database at path, creating the file when it is
// missing, and connects once to prove it usable. Every connection has foreign
// keys on, WAL journaling and a 5 s busy timeout. The pool holds one
// connection, so the process never contends with itself for SQLite's write
// lock. The caller closes the returned DB, which is safe for concurrent use.
func Open(ctx context.Context, path string) (*sql.DB, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("open database %s: %w", path, err)
	}
	// A file: URI with the path escaped, so a ? or a # in the name stays in
	// the name instead of starting the parameters.
	dsn := (&url.URL{Scheme: "file", Path: abs, RawQuery: pragmas}).String()
	pool, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open database %s: %w", path, err)
	}
	pool.SetMaxOpenConns(1)
	ctx, cancel := context.WithTimeout(ctx, openTimeout)
	defer cancel()
	if err := pool.PingContext(ctx); err != nil {
		return nil, errors.Join(fmt.Errorf("open database %s: %w", path, err), pool.Close())
	}
	return pool, nil
}

// Migrate applies the embedded migrations the database has not recorded, in
// version order. Each runs in its own transaction together with its row in
// schema_migrations, so a migration that fails leaves neither its effects nor
// its version behind, and the ones before it stay applied. A database that
// records a version this build does not have is refused untouched: a newer
// Outrider wrote it, and this one cannot know what its schema means.
func Migrate(ctx context.Context, db *sql.DB) error {
	fsys, err := fs.Sub(embedded, "migrations")
	if err != nil {
		return fmt.Errorf("embedded migrations: %w", err)
	}
	return migrate(ctx, db, fsys)
}

// InTx runs fn in a transaction on db and commits it when fn returns nil.
// When fn fails, InTx rolls the transaction back, so a failed write leaves
// nothing behind, and returns fn's error as fn returned it. fn must use only
// tx: the pool's one connection is the transaction's until it ends, so a call
// on db would wait for it until ctx ends.
func InTx(ctx context.Context, db *sql.DB, fn func(*sql.Tx) error) (err error) {
	tx, err := db.BeginTx(ctx, nil)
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

// Key returns the 32 random bytes kept under name, made from crypto/rand on
// the first call for that name and returned unchanged by every later one.
// They are a secret: the caller never logs them or puts them in an answer.
func Key(ctx context.Context, db *sql.DB, name string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, keyTimeout)
	defer cancel()
	fresh := make([]byte, keyLen)
	// crypto/rand.Read never fails: it fills the slice or crashes the
	// program.
	rand.Read(fresh)
	var key []byte
	err := InTx(ctx, db, func(tx *sql.Tx) error {
		// A name that has a key keeps it, so every call after the first
		// reads the bytes the first one kept.
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO secret_keys (name, value, created_at) VALUES (?, ?, ?) ON CONFLICT (name) DO NOTHING`,
			name, fresh, time.Now().UnixMilli(),
		); err != nil {
			return fmt.Errorf("keep a new key: %w", err)
		}
		if err := tx.QueryRowContext(ctx, `SELECT value FROM secret_keys WHERE name = ?`, name).Scan(&key); err != nil {
			return fmt.Errorf("read the key: %w", err)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("key %s: %w", name, err)
	}
	return key, nil
}

// migration is one file of the set: its version, the number before the
// first underscore of its name, and its SQL.
type migration struct {
	version int64
	name    string
	sql     string
}

// migrate is Migrate over the *.sql files at the root of fsys.
func migrate(ctx context.Context, db *sql.DB, fsys fs.FS) error {
	ctx, cancel := context.WithTimeout(ctx, migrateTimeout)
	defer cancel()
	all, err := load(fsys)
	if err != nil {
		return err
	}
	applied, err := appliedVersions(ctx, db)
	if err != nil {
		return err
	}
	if err := checkKnown(applied, all); err != nil {
		return err
	}
	for _, m := range all {
		if applied[m.version] {
			continue
		}
		if err := apply(ctx, db, m); err != nil {
			return err
		}
	}
	return nil
}

// load reads every *.sql file at the root of fsys, sorted by version. A name
// that is not NNNN_name.sql with a version from 1, or two files with one
// version, fails the whole set.
func load(fsys fs.FS) ([]migration, error) {
	names, err := fs.Glob(fsys, "*.sql")
	if err != nil {
		return nil, fmt.Errorf("list migrations: %w", err)
	}
	all := make([]migration, 0, len(names))
	for _, name := range names {
		prefix, _, ok := strings.Cut(name, "_")
		if !ok {
			return nil, fmt.Errorf("migration %s: the name is not NNNN_name.sql", name)
		}
		version, err := strconv.ParseInt(prefix, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("migration %s: version: %w", name, err)
		}
		if version < 1 {
			return nil, fmt.Errorf("migration %s: version %d is below 1", name, version)
		}
		body, err := fs.ReadFile(fsys, name)
		if err != nil {
			return nil, fmt.Errorf("read migration %s: %w", name, err)
		}
		all = append(all, migration{version: version, name: name, sql: string(body)})
	}
	slices.SortFunc(all, func(a, b migration) int { return cmp.Compare(a.version, b.version) })
	// A second file with a version already applied would be skipped forever.
	for i := range len(all) - 1 {
		if all[i].version == all[i+1].version {
			return nil, fmt.Errorf("migrations %s and %s share version %d", all[i].name, all[i+1].name, all[i].version)
		}
	}
	return all, nil
}

// appliedVersions creates schema_migrations when it is missing and returns
// the versions it records.
func appliedVersions(ctx context.Context, db *sql.DB) (map[int64]bool, error) {
	if _, err := db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		version    INTEGER PRIMARY KEY,
		applied_at INTEGER NOT NULL
	) STRICT`); err != nil {
		return nil, fmt.Errorf("create schema_migrations: %w", err)
	}
	rows, err := db.QueryContext(ctx, `SELECT version FROM schema_migrations`)
	if err != nil {
		return nil, fmt.Errorf("read schema_migrations: %w", err)
	}
	defer rows.Close()
	applied := make(map[int64]bool)
	for rows.Next() {
		var version int64
		if err := rows.Scan(&version); err != nil {
			return nil, fmt.Errorf("read schema_migrations: %w", err)
		}
		applied[version] = true
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read schema_migrations: %w", err)
	}
	return applied, nil
}

// checkKnown fails when applied records a version that all does not have.
func checkKnown(applied map[int64]bool, all []migration) error {
	known := make(map[int64]bool, len(all))
	for _, m := range all {
		known[m.version] = true
	}
	for _, version := range slices.Sorted(maps.Keys(applied)) {
		if !known[version] {
			return fmt.Errorf("the database records migration %d, which this build does not have: a newer Outrider wrote it", version)
		}
	}
	return nil
}

// apply runs m on the pool's one connection with foreign keys off, so a
// migration can rebuild a table without the drop of the old one deleting
// every child row through ON DELETE CASCADE. SQLite cannot change
// foreign_keys inside a transaction, so they go off before applyInTx begins
// one and come back on after it ends, committed or not.
func apply(ctx context.Context, db *sql.DB, m migration) (err error) {
	conn, err := db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("migration %s: take the connection: %w", m.name, err)
	}
	defer func() {
		// A connection restoreForeignKeys discarded is closed already.
		if cerr := conn.Close(); cerr != nil && !errors.Is(cerr, sql.ErrConnDone) {
			err = errors.Join(err, fmt.Errorf("migration %s: release the connection: %w", m.name, cerr))
		}
	}()
	// Deferred before foreign keys go off, so they come back on however the
	// rest ends.
	defer func() {
		if rerr := restoreForeignKeys(ctx, conn); rerr != nil {
			err = errors.Join(err, fmt.Errorf("migration %s: %w", m.name, rerr))
		}
	}()
	if _, err := conn.ExecContext(ctx, `PRAGMA foreign_keys = OFF`); err != nil {
		return fmt.Errorf("migration %s: turn foreign keys off: %w", m.name, err)
	}
	return applyInTx(ctx, conn, m)
}

// applyInTx runs m, records its version and checks that no row points at a
// missing parent, all in one transaction on conn, so a migration that fails
// leaves nothing behind.
func applyInTx(ctx context.Context, conn *sql.Conn, m migration) (err error) {
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin migration %s: %w", m.name, err)
	}
	defer func() {
		// After a commit there is nothing left to roll back.
		if rerr := tx.Rollback(); rerr != nil && !errors.Is(rerr, sql.ErrTxDone) {
			err = errors.Join(err, fmt.Errorf("roll back migration %s: %w", m.name, rerr))
		}
	}()
	if _, err := tx.ExecContext(ctx, m.sql); err != nil {
		return fmt.Errorf("migration %s: %w", m.name, err)
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)`,
		m.version, time.Now().UnixMilli(),
	); err != nil {
		return fmt.Errorf("record migration %s: %w", m.name, err)
	}
	if err := checkForeignKeys(ctx, tx); err != nil {
		return fmt.Errorf("migration %s: %w", m.name, err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit migration %s: %w", m.name, err)
	}
	return nil
}

// checkForeignKeys fails when a row points at a parent row that does not
// exist. With foreign keys off, nothing else stops a migration leaving one.
func checkForeignKeys(ctx context.Context, tx *sql.Tx) error {
	var table, parent string
	err := tx.QueryRowContext(ctx, `SELECT "table", parent FROM pragma_foreign_key_check LIMIT 1`).Scan(&table, &parent)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil
	case err != nil:
		return fmt.Errorf("foreign_key_check: %w", err)
	}
	return fmt.Errorf("a row of %s points at a %s row that does not exist", table, parent)
}

// restoreForeignKeys turns foreign keys back on for conn, on a context of its
// own bounded by restoreTimeout. When they do not come on, it discards conn,
// so the pool never hands it out again and opens a new connection, which the
// DSN sets up, in its place.
func restoreForeignKeys(ctx context.Context, conn *sql.Conn) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), restoreTimeout)
	defer cancel()
	err := foreignKeysOn(ctx, conn)
	if err == nil {
		return nil
	}
	// Raw returns what its function returns, and driver.ErrBadConn makes
	// database/sql close the connection instead of pooling it.
	if derr := conn.Raw(func(any) error { return driver.ErrBadConn }); !errors.Is(derr, driver.ErrBadConn) {
		err = errors.Join(err, fmt.Errorf("discard the connection: %w", derr))
	}
	return fmt.Errorf("turn foreign keys back on: %w", err)
}

// foreignKeysOn turns foreign keys on for conn and reads them back, since
// inside a transaction SQLite ignores the PRAGMA without an error.
func foreignKeysOn(ctx context.Context, conn *sql.Conn) error {
	if _, err := conn.ExecContext(ctx, `PRAGMA foreign_keys = ON`); err != nil {
		return fmt.Errorf("set: %w", err)
	}
	var on int
	if err := conn.QueryRowContext(ctx, `PRAGMA foreign_keys`).Scan(&on); err != nil {
		return fmt.Errorf("read back: %w", err)
	}
	if on != 1 {
		return errors.New("PRAGMA foreign_keys still reads 0")
	}
	return nil
}
