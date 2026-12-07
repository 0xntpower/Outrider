package egress_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"reflect"
	"strings"
	"testing"

	"outrider/internal/egress"
)

// torScope is a Tor scan's scope, with the nonce the Tor egress sends as the
// SOCKS user name.
var torScope = egress.Scope{ScanID: 7, Hosts: []string{"site.example"}, Ports: []int{80, 443}, Isolation: "6f1d0c3a9be24e57"}

// trapResolver fails the test when anything resolves through it.
type trapResolver struct{ t *testing.T }

func (r trapResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	r.t.Errorf("Tor mode resolved %s", host)
	return nil, errors.New("tor mode must not resolve")
}

// newTorFixture is a fixture in Tor mode. Its proxy reaches every site
// through fake, a SOCKS5 server that connects each CONNECT to the fixture's
// upstream server, and its Resolver and Dial fail the test when called.
func newTorFixture(t *testing.T) (*fixture, *fakeSOCKS) {
	t.Helper()
	fake := startFakeSOCKS(t)
	f := newFixture(t, func(p *egress.Proxy) {
		p.Resolver = trapResolver{t}
		p.Dial = func(_ context.Context, _, address string) (net.Conn, error) {
			t.Errorf("Tor mode dialed %s directly", address)
			return nil, errors.New("tor mode must not dial directly")
		}
		p.SOCKS = fake.addr
		p.SOCKSDial = (&net.Dialer{}).DialContext
	})
	fake.forwardTo(f.upstream.Listener.Addr().String())
	return f, fake
}

// throughTor is the CONNECT the fake should see for host and port from a
// client on loopback under s.
func throughTor(s egress.Scope, addrType byte, host string, port int) socksRequest {
	return socksRequest{addrType: addrType, host: host, port: port, user: s.Isolation, password: "127.0.0.1"}
}

func wantSOCKS(t *testing.T, fake *fakeSOCKS, accepted int, want ...socksRequest) {
	t.Helper()
	if want == nil {
		want = []socksRequest{}
	}
	gotAccepted, got := fake.seen()
	if gotAccepted != accepted || !reflect.DeepEqual(got, want) {
		t.Fatalf("the fake SOCKS server accepted %d connections carrying %+v, want %d carrying %+v", gotAccepted, got, accepted, want)
	}
}

// T1: Tor mode hands Tor the host name and never resolves it.
func TestTorModeNeverResolves(t *testing.T) {
	f, fake := newTorFixture(t)
	f.scope(torScope)

	code, conn, br := f.connect("site.example:443")
	wantStatus(t, code, http.StatusOK)
	fmt.Fprint(conn, "GET /through HTTP/1.1\r\nHost: site.example\r\n\r\n")
	up, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("response through the tunnel: %v", err)
	}
	body, err := io.ReadAll(up.Body)
	up.Body.Close()
	if err != nil || string(body) != "hello" {
		t.Fatalf("body through the tunnel = %q, %v, want hello", body, err)
	}
	code, _, got := f.get("http://site.example/x", nil)
	wantStatus(t, code, http.StatusOK)
	if got != "hello" {
		t.Fatalf("body = %q, want hello", got)
	}
	wantSOCKS(t, fake, 2,
		throughTor(torScope, socksName, "site.example", 443),
		throughTor(torScope, socksName, "site.example", 80),
	)
}

// T2: when Tor fails, the scanner gets a 502, a start URL's host and port is
// logged unreachable, and nothing tries another way.
func TestTorModeRefusingSOCKSGives502(t *testing.T) {
	f, fake := newTorFixture(t)
	fake.refuse()
	s := torScope
	s.Targets = []string{"site.example:443", "site.example:80"}
	f.scope(s)

	code, _, _ := f.connect("site.example:443")
	wantStatus(t, code, http.StatusBadGateway)
	code, _, _ = f.get("http://site.example/x", nil)
	wantStatus(t, code, http.StatusBadGateway)
	wantRefusals(t, f.refusals(7),
		refused(7, "site.example", 443, egress.ReasonUnreachable),
		refused(7, "site.example", 80, egress.ReasonUnreachable),
	)
	wantSOCKS(t, fake, 2,
		throughTor(s, socksName, "site.example", 443),
		throughTor(s, socksName, "site.example", 80),
	)
}

// T3: each scan and each scanner gets circuits of its own. Tor isolates
// streams by their SOCKS credentials, so they are the scan's nonce and the
// client's address, and a pooled connection, which keeps the credentials it
// was opened with, never carries another scan's or another client's request.
func TestTorModeIsolatesScansAndScanners(t *testing.T) {
	f, fake := newTorFixture(t)
	f.scope(torScope)
	code, _, _ := f.get("http://site.example/x", nil)
	wantStatus(t, code, http.StatusOK)

	next := egress.Scope{ScanID: 8, Hosts: []string{"site.example"}, Ports: []int{80, 443}, Isolation: "0a7e5c94d1f3b268"}
	f.scope(next)
	code, _, _ = f.get("http://site.example/x", nil)
	wantStatus(t, code, http.StatusOK)
	// Another scanner of the same scan, from the address httptest gives a
	// request.
	rec := httptest.NewRecorder()
	f.proxy.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://site.example/x", nil))
	wantStatus(t, rec.Code, http.StatusOK)

	other := throughTor(next, socksName, "site.example", 80)
	other.password = "192.0.2.1"
	wantSOCKS(t, fake, 3,
		throughTor(torScope, socksName, "site.example", 80),
		throughTor(next, socksName, "site.example", 80),
		other,
	)
	if _, _, seen := f.recorded(); len(seen) != 3 {
		t.Fatalf("upstream saw %d requests, want 3", len(seen))
	}
	// Scan 7's pooled connection closed when the scope moved on.
	fake.waitClosed(t, 0)
}

// Egress reads the scope only on a request, so the request after the scope
// is cleared is the one that finds no scan and closes the last scan's pooled
// connections.
func TestTorModeClosesPooledConnectionsWhenTheScopeMovesOn(t *testing.T) {
	f, fake := newTorFixture(t)
	f.scope(torScope)
	code, _, _ := f.get("http://site.example/x", nil)
	wantStatus(t, code, http.StatusOK)

	if err := egress.ClearScope(f.scopePath); err != nil {
		t.Fatal(err)
	}
	code, _, _ = f.get("http://site.example/x", nil)
	wantStatus(t, code, http.StatusForbidden)
	fake.waitClosed(t, 0)
	wantSOCKS(t, fake, 1, throughTor(torScope, socksName, "site.example", 80))
}

// An IP literal is judged as in direct mode, since Tor would connect to it as
// given. A name is never judged: the trap resolver would fail the test.
func TestTorModeJudgesOnlyIPLiterals(t *testing.T) {
	f, fake := newTorFixture(t)
	s := torScope
	s.Hosts = []string{"10.0.0.5", "93.184.216.34", "site.example"}
	f.scope(s)

	code, _, _ := f.connect("10.0.0.5:443")
	wantStatus(t, code, http.StatusForbidden)
	code, _, _ = f.get("http://10.0.0.5/x", nil)
	wantStatus(t, code, http.StatusForbidden)
	wantRefusals(t, f.refusals(7),
		refused(7, "10.0.0.5", 443, egress.ReasonPrivate),
		refused(7, "10.0.0.5", 80, egress.ReasonPrivate),
	)
	wantSOCKS(t, fake, 0)

	for _, target := range []string{"site.example:443", "93.184.216.34:443"} {
		admitted, conn, _ := f.connect(target)
		wantStatus(t, admitted, http.StatusOK)
		conn.Close()
	}
	wantSOCKS(t, fake, 2,
		throughTor(s, socksName, "site.example", 443),
		throughTor(s, socksIPv4, "93.184.216.34", 443),
	)
}

// A scope without a nonce would put its scan on circuits other streams
// share, so it admits nothing.
func TestTorModeRefusesAScopeWithoutIsolation(t *testing.T) {
	f, fake := newTorFixture(t)
	s := torScope
	s.Isolation = ""
	f.scope(s)

	code, _, _ := f.connect("site.example:443")
	wantStatus(t, code, http.StatusForbidden)
	code, _, _ = f.get("http://site.example/x", nil)
	wantStatus(t, code, http.StatusForbidden)
	code, _, _ = f.connect("elsewhere.example:443")
	wantStatus(t, code, http.StatusForbidden)
	wantRefusals(t, f.refusals(7),
		refused(7, "site.example", 443, egress.ReasonNoIsolation),
		refused(7, "site.example", 80, egress.ReasonNoIsolation),
		refused(7, "elsewhere.example", 443, egress.ReasonNoIsolation),
	)
	wantSOCKS(t, fake, 0)
}

// Direct mode's answers name egress and the destination, which a scanner
// might copy into a request to the site. Tor mode's carry the status alone.
func TestTorModeAnswersWithoutABody(t *testing.T) {
	f, fake := newTorFixture(t)
	f.scope(torScope)

	code, _, body := f.get("http://elsewhere.example/x", nil)
	wantStatus(t, code, http.StatusForbidden)
	if body != "" {
		t.Fatalf("refusal body = %q, want none", body)
	}
	fake.refuse()
	code, _, body = f.get("http://site.example/x", nil)
	wantStatus(t, code, http.StatusBadGateway)
	if body != "" {
		t.Fatalf("failure body = %q, want none", body)
	}

	cases := []struct {
		method, target string
		want           int
	}{
		{http.MethodConnect, "elsewhere.example:443", http.StatusForbidden},
		{http.MethodConnect, "site.example:443", http.StatusBadGateway},
		{http.MethodConnect, "site.example:0", http.StatusBadRequest},
		{http.MethodGet, "/", http.StatusBadRequest},
	}
	for _, c := range cases {
		rec := httptest.NewRecorder()
		f.proxy.ServeHTTP(rec, httptest.NewRequest(c.method, c.target, nil))
		if rec.Code != c.want || rec.Body.Len() != 0 {
			t.Fatalf("%s %s = %d with body %q, want %d and no body", c.method, c.target, rec.Code, rec.Body, c.want)
		}
	}

	if err := os.WriteFile(f.scopePath, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, body = f.get("http://site.example/x", nil)
	wantStatus(t, code, http.StatusServiceUnavailable)
	if body != "" {
		t.Fatalf("unreadable scope body = %q, want none", body)
	}
}

// A scope rewritten with a new nonce for the same scan moves the scan's plain
// HTTP onto the new credentials, as its tunnels move, rather than leaving it on
// a pooled connection opened with the old ones.
func TestTorModeFollowsANewNonceForTheSameScan(t *testing.T) {
	f, fake := newTorFixture(t)
	f.scope(torScope)
	code, _, _ := f.get("http://site.example/x", nil)
	wantStatus(t, code, http.StatusOK)

	renewed := torScope
	renewed.Isolation = "c3b19e0f5a7d2468"
	f.scope(renewed)
	code, _, _ = f.get("http://site.example/x", nil)
	wantStatus(t, code, http.StatusOK)
	wantSOCKS(t, fake, 2,
		throughTor(torScope, socksName, "site.example", 80),
		throughTor(renewed, socksName, "site.example", 80),
	)
}

// In Tor mode the upstream connection's address is Tor's SOCKS port, which
// says nothing of the site, and the nonce is a credential.
func TestTorModeLogsNeitherTheSOCKSPortNorTheNonce(t *testing.T) {
	f, fake := newTorFixture(t)
	f.scope(torScope)
	code, conn, _ := f.connect("site.example:443")
	wantStatus(t, code, http.StatusOK)
	conn.Close()

	log := f.log.String()
	if !strings.Contains(log, `"msg":"connection allowed"`) {
		t.Fatalf("log %s holds no allowed connection", log)
	}
	if strings.Contains(log, fake.addr.String()) || strings.Contains(log, torScope.Isolation) {
		t.Fatalf("log %s holds Tor's SOCKS address %s or the nonce", log, fake.addr)
	}
}
