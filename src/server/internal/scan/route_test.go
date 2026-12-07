package scan_test

import (
	"encoding/json"
	"strconv"
	"testing"

	"outrider/internal/scan"
)

func TestRouteText(t *testing.T) {
	routes := upFrom(scan.RouteDirect)
	if len(routes) != 2 || routes[0] != scan.RouteDirect || routes[1] != scan.RouteTor {
		t.Fatalf("the walk found the routes %v, want direct and tor", routes)
	}
	for route, text := range map[scan.Route]string{scan.RouteDirect: "direct", scan.RouteTor: "tor"} {
		if got := route.String(); got != text {
			t.Errorf("%d.String() = %q, want %q", int(route), got, text)
		}
		b, err := json.Marshal(route)
		if err != nil || string(b) != `"`+text+`"` {
			t.Errorf("Marshal(%v) = %s, %v, want %q", route, b, err, text)
		}
		var back scan.Route
		if err := json.Unmarshal(b, &back); err != nil || back != route {
			t.Errorf("Unmarshal(%s) = %v, %v, want %v", b, back, err, route)
		}
		if parsed, err := scan.ParseRoute(text); err != nil || parsed != route {
			t.Errorf("ParseRoute(%q) = %v, %v, want %v", text, parsed, err, route)
		}
	}
	for _, text := range []string{"", "onion", "Tor", "DIRECT", " tor"} {
		if r, err := scan.ParseRoute(text); err == nil {
			t.Errorf("ParseRoute(%q) = %v, want an error", text, r)
		}
		r := scan.RouteTor
		if err := r.UnmarshalText([]byte(text)); err == nil || r != scan.RouteTor {
			t.Errorf("UnmarshalText(%q) = %v leaving %v, want an error and the route unchanged", text, err, r)
		}
	}
	for _, r := range []scan.Route{0, 3, -1} {
		if b, err := r.MarshalText(); err == nil {
			t.Errorf("Route(%d).MarshalText() = %s, want an error", int(r), b)
		}
		if got, want := r.String(), "Route("+strconv.Itoa(int(r))+")"; got != want {
			t.Errorf("String() = %q, want %q", got, want)
		}
	}
}
