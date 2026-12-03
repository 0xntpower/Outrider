package site

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// queryTimeout bounds each Store call. A write can wait the database's 5 s
// busy timeout for another process's lock, so it leaves room past that.
const queryTimeout = 10 * time.Second

// The errors Store returns for a request it cannot carry out. Their messages
// are fit to show the owner.
var (
	// ErrNotFound means no site has the id.
	ErrNotFound = errors.New("no such site")
	// ErrNameTaken means another site has the name, whatever its case.
	ErrNameTaken = errors.New("another site has this name")
	// ErrBusy means the site has a scan queued or running, so it cannot be
	// deleted.
	ErrBusy = errors.New("the site has a scan queued or running")
)

// ActiveScans tells the store whether a site has a scan queued or running.
// The scan subsystem implements it, and cmd/outrider wires it in.
type ActiveScans interface {
	HasActive(ctx context.Context, siteID int64) (bool, error)
}

// Store keeps the sites in the sites and site_urls tables, which it alone
// writes. Every write validates the site as validate does, so a stored name
// is trimmed and 1 to 100 characters long, unique whatever its ASCII case,
// and a stored site has 1 to 20 URLs in ParseURL's form, each once, at
// positions from 0 in the order the owner gave them.
//
// A Store is safe for concurrent use.
type Store struct {
	db     *sql.DB
	active ActiveScans
}

// NewStore returns the store of the sites in db. Delete asks active whether
// a site has a scan queued or running.
func NewStore(db *sql.DB, active ActiveScans) *Store {
	return &Store{db: db, active: active}
}

// Create validates the site and saves it. A bad name or URL is a
// *ValidationError, and a name another site has is ErrNameTaken.
func (s *Store) Create(ctx context.Context, name string, urls []string) (Site, error) {
	name, urls, err := validate(name, urls)
	if err != nil {
		return Site{}, fmt.Errorf("create site: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	created := time.Now().UnixMilli()
	var id int64
	err = s.inTx(ctx, func(tx *sql.Tx) error {
		if err := nameFree(ctx, tx, name, 0); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `INSERT INTO sites (name, created_at) VALUES (?, ?)`, name, created)
		if err != nil {
			return fmt.Errorf("insert: %w", err)
		}
		if id, err = res.LastInsertId(); err != nil {
			return fmt.Errorf("read the new id: %w", err)
		}
		return insertURLs(ctx, tx, id, urls)
	})
	if err != nil {
		return Site{}, fmt.Errorf("create site %q: %w", name, err)
	}
	return newSite(id, name, created, urls), nil
}

// Get returns the site with id, or ErrNotFound.
func (s *Store) Get(ctx context.Context, id int64) (Site, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	sites, err := s.query(ctx, `SELECT s.id, s.name, s.created_at, u.url
		FROM sites AS s JOIN site_urls AS u ON u.site_id = s.id
		WHERE s.id = ? ORDER BY u.position`, id)
	if err != nil {
		return Site{}, fmt.Errorf("get site %d: %w", id, err)
	}
	if len(sites) == 0 {
		return Site{}, fmt.Errorf("get site %d: %w", id, ErrNotFound)
	}
	return sites[0], nil
}

// List returns every site, ordered by name whatever its ASCII case. No sites
// is an empty list, never nil.
func (s *Store) List(ctx context.Context) ([]Site, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	// The name column collates NOCASE, and no two sites share a name under
	// it, so each site's rows come together.
	sites, err := s.query(ctx, `SELECT s.id, s.name, s.created_at, u.url
		FROM sites AS s JOIN site_urls AS u ON u.site_id = s.id
		ORDER BY s.name, s.id, u.position`)
	if err != nil {
		return nil, fmt.Errorf("list sites: %w", err)
	}
	return sites, nil
}

// Update validates the site and replaces the name and URLs of the site with
// id. A bad name or URL is a *ValidationError, a missing site ErrNotFound,
// and a name another site has ErrNameTaken. The site's own name in another
// case is no clash. Scans already queued keep the URLs they were queued with.
func (s *Store) Update(ctx context.Context, id int64, name string, urls []string) (Site, error) {
	name, urls, err := validate(name, urls)
	if err != nil {
		return Site{}, fmt.Errorf("update site %d: %w", id, err)
	}
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	var created int64
	err = s.inTx(ctx, func(tx *sql.Tx) error {
		err := tx.QueryRowContext(ctx, `SELECT created_at FROM sites WHERE id = ?`, id).Scan(&created)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			return ErrNotFound
		case err != nil:
			return fmt.Errorf("read: %w", err)
		}
		if err := nameFree(ctx, tx, name, id); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE sites SET name = ? WHERE id = ?`, name, id); err != nil {
			return fmt.Errorf("rename: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM site_urls WHERE site_id = ?`, id); err != nil {
			return fmt.Errorf("remove the old URLs: %w", err)
		}
		return insertURLs(ctx, tx, id, urls)
	})
	if err != nil {
		return Site{}, fmt.Errorf("update site %d: %w", id, err)
	}
	return newSite(id, name, created, urls), nil
}

// Delete deletes the site with id, and with it its URLs, its scans with all
// they hold, and its dismissals. A site with a scan queued or running is
// ErrBusy, and a missing one ErrNotFound.
//
// The check and the delete are two steps, since the scans are another
// subsystem's, so a scan queued between them is deleted with the site.
func (s *Store) Delete(ctx context.Context, id int64) error {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	busy, err := s.active.HasActive(ctx, id)
	if err != nil {
		return fmt.Errorf("delete site %d: check its scans: %w", id, err)
	}
	if busy {
		return fmt.Errorf("delete site %d: %w", id, ErrBusy)
	}
	res, err := s.db.ExecContext(ctx, `DELETE FROM sites WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("delete site %d: %w", id, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("delete site %d: count the rows: %w", id, err)
	}
	if n == 0 {
		return fmt.Errorf("delete site %d: %w", id, ErrNotFound)
	}
	return nil
}

// query runs q, which selects id, name, created_at and url, one row per URL,
// with each site's rows together and in position order, and returns the
// sites. No rows is an empty list.
func (s *Store) query(ctx context.Context, q string, args ...any) ([]Site, error) {
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("query: %w", err)
	}
	defer rows.Close()
	sites := []Site{}
	for rows.Next() {
		var (
			id, created int64
			name, u     string
		)
		if err := rows.Scan(&id, &name, &created, &u); err != nil {
			return nil, fmt.Errorf("read a row: %w", err)
		}
		if n := len(sites); n == 0 || sites[n-1].ID != id {
			sites = append(sites, Site{ID: id, Name: name, CreatedAt: time.UnixMilli(created).UTC()})
		}
		last := &sites[len(sites)-1]
		last.URLs = append(last.URLs, u)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read the rows: %w", err)
	}
	for i := range sites {
		sites[i].Hosts = Hosts(sites[i].URLs)
	}
	return sites, nil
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

// nameFree returns ErrNameTaken when a site other than the one with id has
// name. The name column collates NOCASE, so the comparison ignores ASCII
// case. Create passes id 0, which no site has.
func nameFree(ctx context.Context, tx *sql.Tx, name string, id int64) error {
	var taken bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM sites WHERE name = ? AND id <> ?)`, name, id).Scan(&taken)
	switch {
	case err != nil:
		return fmt.Errorf("check the name: %w", err)
	case taken:
		return ErrNameTaken
	}
	return nil
}

// insertURLs saves urls as the site's, at positions from 0.
func insertURLs(ctx context.Context, tx *sql.Tx, siteID int64, urls []string) error {
	for i, u := range urls {
		if _, err := tx.ExecContext(ctx, `INSERT INTO site_urls (site_id, position, url) VALUES (?, ?, ?)`, siteID, i, u); err != nil {
			return fmt.Errorf("insert URL %d: %w", i, err)
		}
	}
	return nil
}

// newSite is the site with these values, its hosts derived from urls.
func newSite(id int64, name string, created int64, urls []string) Site {
	return Site{ID: id, Name: name, URLs: urls, Hosts: Hosts(urls), CreatedAt: time.UnixMilli(created).UTC()}
}
