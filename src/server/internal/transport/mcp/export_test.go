package mcptransport

import (
	"net/http"
	"slices"
	"time"
)

// Answer is answer, for the budget test.
var Answer = answer

// ResultBudget is resultBudget, the most one call answers.
const ResultBudget = resultBudget

// Instructions is what the server tells a model that has just connected.
var Instructions = instructions

// HandlerAt is Handler on a server whose clock reads now, for the tests of
// a confirmation's expiry.
func HandlerAt(d Deps, now func() time.Time) http.Handler {
	s := newServer(d)
	s.now = now
	return s.handler()
}

// ToolNames is the name of every tool the server lists. Building the tools
// calls nothing, so a server with no wiring builds them.
func ToolNames() []string {
	var s server
	tools := slices.Concat(s.views(), s.actions())
	names := make([]string, 0, len(tools))
	for _, t := range tools {
		names = append(names, t.name)
	}
	return names
}
