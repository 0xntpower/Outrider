package mcptransport

import (
	"net/http"
	"time"
)

// Answer is answer, for the budget test.
var Answer = answer

// HandlerAt is Handler on a server whose clock reads now, for the tests of
// a confirmation's expiry.
func HandlerAt(d Deps, now func() time.Time) http.Handler {
	s := newServer(d)
	s.now = now
	return s.handler()
}
