package db

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

// spendTimeout bounds a Spend call. Its write can wait the 5 s busy timeout
// for another process's lock, so it leaves room past that.
const spendTimeout = 10 * time.Second

// SpentConfirmations is the record of the confirmations that have been
// used, in the spent_confirmations table, so a confirmation counts once, a
// restart included. A confirmation is named by its MAC, and its record is
// kept at least until it expires, after which the confirmation is refused
// anyway.
//
// Safe for concurrent use.
type SpentConfirmations struct {
	db *sql.DB
}

// NewSpentConfirmations is the record kept in db, which Migrate has brought
// up to date.
func NewSpentConfirmations(db *sql.DB) SpentConfirmations {
	return SpentConfirmations{db: db}
}

// Spend records the confirmation named mac as used until expires, and
// reports whether it was unused until now. In the same transaction it drops
// every record that expired by prune. The caller sets prune a margin before
// now, so a clock that jumps forward by up to that margin and is put right
// finds no confirmation that holds again without its record. A longer jump
// can drop one.
func (s SpentConfirmations) Spend(ctx context.Context, mac string, expires, prune time.Time) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, spendTimeout)
	defer cancel()
	var fresh bool
	err := InTx(ctx, s.db, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM spent_confirmations WHERE expires_at <= ?`, prune.UnixMilli()); err != nil {
			return fmt.Errorf("drop the expired records: %w", err)
		}
		res, err := tx.ExecContext(ctx,
			`INSERT INTO spent_confirmations (mac, expires_at) VALUES (?, ?) ON CONFLICT (mac) DO NOTHING`,
			mac, expires.UnixMilli())
		if err != nil {
			return fmt.Errorf("record it: %w", err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return fmt.Errorf("record it: %w", err)
		}
		fresh = n == 1
		return nil
	})
	if err != nil {
		return false, fmt.Errorf("spend a confirmation: %w", err)
	}
	return fresh, nil
}
