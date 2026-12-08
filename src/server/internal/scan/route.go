package scan

import (
	"fmt"
	"strconv"
)

// Route is the way a scan's requests leave for the site. The zero value means
// unset and is not a route, so it neither marshals nor parses.
type Route int

// The routes.
const (
	// RouteDirect leaves through outrider-egress, from the host's own
	// address.
	RouteDirect Route = iota + 1
	// RouteTor leaves through outrider-egress-tor and the Tor network, from a
	// Tor exit's address.
	RouteTor
)

var routeNames = [...]string{
	RouteDirect: "direct",
	RouteTor:    "tor",
}

// ParseRoute reads the text form, direct or tor, in lowercase only. Anything
// else is an error.
func ParseRoute(s string) (Route, error) {
	for r := RouteDirect; r <= RouteTor; r++ {
		if routeNames[r] == s {
			return r, nil
		}
	}
	return 0, fmt.Errorf("unknown route %q", s)
}

func (r Route) valid() bool {
	return r >= RouteDirect && r <= RouteTor
}

// String returns the text form, or Route(n) for a value that is not a route.
func (r Route) String() string {
	if !r.valid() {
		return "Route(" + strconv.Itoa(int(r)) + ")"
	}
	return routeNames[r]
}

// MarshalText returns the text form. It fails on a value that is not a route,
// the unset zero included.
func (r Route) MarshalText() ([]byte, error) {
	if !r.valid() {
		return nil, fmt.Errorf("marshal %v: not a route", r)
	}
	return []byte(routeNames[r]), nil
}

// UnmarshalText parses the text form as ParseRoute does, and leaves r
// unchanged on an error.
func (r *Route) UnmarshalText(b []byte) error {
	v, err := ParseRoute(string(b))
	if err != nil {
		return err
	}
	*r = v
	return nil
}

// Lane is the egress one route's scans go through: its scope file and
// refusal log, its probes of the start URLs, and the proxy address the
// route's jobs name. One field of the scan picks them all, so they cannot
// disagree. Both lanes probe: the Tor lane to judge blocks and find
// redirects out of the scan's scope, the direct lane to find those redirects
// alone (Plan A R28).
//
// A Lane is a plain value. Its Scope is used by the scan worker alone, but for
// Refusals, which View may call beside it, and its Probe by the worker alone.
type Lane struct {
	Scope Scope
	Probe Prober
	Proxy string
}
