package egress_test

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"outrider/internal/egress"
)

// lockedBuffer is a log sink the proxy's goroutines and the test share.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// seenRequest is what the upstream server saw of one request.
type seenRequest struct {
	host   string
	path   string
	header http.Header
}

// fixture runs a proxy on a real loopback server. Its resolver answers from
// answers, and its dialer records the address it was asked for and connects
// every dial to the upstream test server instead.
type fixture struct {
	t         *testing.T
	scopePath string
	logDir    string
	proxy     *egress.Proxy
	proxyAddr string
	upstream  *httptest.Server
	log       *lockedBuffer

	mu      sync.Mutex
	answers map[string][]netip.Addr
	lookups []string
	dials   []string
	seen    []seenRequest
}

func newFixture(t *testing.T, opts ...func(*egress.Proxy)) *fixture {
	t.Helper()
	dir := t.TempDir()
	f := &fixture{
		t:         t,
		scopePath: filepath.Join(dir, "scope", "scope.json"),
		logDir:    filepath.Join(dir, "log"),
		log:       &lockedBuffer{},
		answers:   map[string][]netip.Addr{},
	}
	for _, d := range []string{filepath.Dir(f.scopePath), f.logDir} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	f.upstream = httptest.NewServer(http.HandlerFunc(f.serveUpstream))
	t.Cleanup(f.upstream.Close)
	f.proxy = &egress.Proxy{
		ScopePath: f.scopePath,
		LogDir:    f.logDir,
		Resolver:  f,
		Dial:      f.dial,
		Logger:    slog.New(slog.NewJSONHandler(f.log, nil)),
	}
	for _, opt := range opts {
		opt(f.proxy)
	}
	srv := httptest.NewServer(f.proxy)
	t.Cleanup(srv.Close)
	t.Cleanup(f.proxy.CloseTunnels)
	f.proxyAddr = srv.Listener.Addr().String()
	return f
}

func (f *fixture) serveUpstream(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.seen = append(f.seen, seenRequest{host: r.Host, path: r.URL.Path, header: r.Header.Clone()})
	f.mu.Unlock()
	if r.URL.Path == "/redirect" {
		http.Redirect(w, r, "http://10.0.0.1/", http.StatusFound)
		return
	}
	io.WriteString(w, "hello")
}

func (f *fixture) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	host = strings.TrimSuffix(host, ".")
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lookups = append(f.lookups, host)
	if a, ok := f.answers[host]; ok {
		return a, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

func (f *fixture) dial(ctx context.Context, network, address string) (net.Conn, error) {
	f.mu.Lock()
	f.dials = append(f.dials, address)
	f.mu.Unlock()
	return (&net.Dialer{}).DialContext(ctx, network, f.upstream.Listener.Addr().String())
}

func (f *fixture) scope(s egress.Scope) {
	f.t.Helper()
	if err := egress.WriteScope(f.scopePath, s); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) answer(host string, addrs ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, a := range addrs {
		f.answers[host] = append(f.answers[host], netip.MustParseAddr(a))
	}
}

func (f *fixture) recorded() (lookups, dials []string, seen []seenRequest) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slicesClone(f.lookups), slicesClone(f.dials), slicesClone(f.seen)
}

func slicesClone[T any](s []T) []T { return append([]T(nil), s...) }

// connect sends CONNECT authority to the proxy and returns the status it
// answers. On a 200 the returned reader and conn carry the tunnel.
func (f *fixture) connect(authority string) (int, net.Conn, *bufio.Reader) {
	f.t.Helper()
	conn, err := (&net.Dialer{}).DialContext(f.t.Context(), "tcp", f.proxyAddr)
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { conn.Close() })
	if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		f.t.Fatal(err)
	}
	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", authority, authority)
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		f.t.Fatalf("CONNECT %s: %v", authority, err)
	}
	resp.Body.Close()
	return resp.StatusCode, conn, br
}

// get sends GET target through the proxy in absolute form and returns the
// response's status, header and body.
func (f *fixture) get(target string, header http.Header) (int, http.Header, string) {
	f.t.Helper()
	tr := &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: f.proxyAddr})}
	defer tr.CloseIdleConnections()
	req, err := http.NewRequestWithContext(f.t.Context(), http.MethodGet, target, nil)
	if err != nil {
		f.t.Fatal(err)
	}
	if header != nil {
		req.Header = header
	}
	resp, err := tr.RoundTrip(req)
	if err != nil {
		f.t.Fatalf("GET %s: %v", target, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		f.t.Fatal(err)
	}
	return resp.StatusCode, resp.Header, string(body)
}

// refusals is the scan's refusal log with the times dropped.
func (f *fixture) refusals(scanID int64) []egress.Refusal {
	f.t.Helper()
	got, err := egress.ReadRefusals(f.logDir, scanID)
	if err != nil {
		f.t.Fatal(err)
	}
	for i := range got {
		got[i].Time = time.Time{}
	}
	return got
}

func refused(scanID int64, host string, port int, reason string) egress.Refusal {
	return egress.Refusal{ScanID: scanID, Host: host, Port: port, Reason: reason}
}

func wantStatus(t *testing.T, got, want int) {
	t.Helper()
	if got != want {
		t.Fatalf("status = %d, want %d", got, want)
	}
}

func wantRefusals(t *testing.T, got []egress.Refusal, want ...egress.Refusal) {
	t.Helper()
	if len(want) == 0 {
		want = []egress.Refusal{}
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("refusals = %+v, want %+v", got, want)
	}
}

var siteScope = egress.Scope{ScanID: 7, Hosts: []string{"site.example"}, Ports: []int{80, 443}}

func TestConnectAdmittedHostTunnels(t *testing.T) {
	f := newFixture(t)
	f.scope(siteScope)
	f.answer("site.example", "93.184.216.34")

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
	if _, _, seen := f.recorded(); len(seen) != 1 || seen[0].path != "/through" {
		t.Fatalf("upstream saw %+v, want one request for /through", seen)
	}
	if !strings.Contains(f.log.String(), `"decision":"allowed"`) {
		t.Fatalf("no allowed decision in the log:\n%s", f.log)
	}
}

func TestConnectOutOfScopeRefusedAndLogged(t *testing.T) {
	f := newFixture(t)
	f.scope(siteScope)
	f.answer("elsewhere.example", "93.184.216.34")

	code, _, _ := f.connect("elsewhere.example:443")
	wantStatus(t, code, http.StatusForbidden)
	wantRefusals(t, f.refusals(7), refused(7, "elsewhere.example", 443, egress.ReasonOutOfScope))
	if lookups, dials, _ := f.recorded(); len(lookups)+len(dials) != 0 {
		t.Fatalf("an out-of-scope host was resolved %v or dialed %v", lookups, dials)
	}
	for _, want := range []string{`"decision":"refused"`, `"reason":"host out of scope"`, `"scan_id":7`, `"host":"elsewhere.example"`, `"port":443`} {
		if !strings.Contains(f.log.String(), want) {
			t.Fatalf("log lacks %s:\n%s", want, f.log)
		}
	}
}

func TestConnectPrivateAnswerRefused(t *testing.T) {
	f := newFixture(t)
	f.scope(siteScope)
	f.answer("site.example", "10.0.0.5")

	code, _, _ := f.connect("site.example:443")
	wantStatus(t, code, http.StatusForbidden)
	wantRefusals(t, f.refusals(7), refused(7, "site.example", 443, egress.ReasonPrivate))
	if _, dials, _ := f.recorded(); len(dials) != 0 {
		t.Fatalf("dialed %v for a private answer", dials)
	}
}

func TestConnectMixedAnswersRefused(t *testing.T) {
	f := newFixture(t)
	f.scope(siteScope)
	f.answer("site.example", "93.184.216.34", "192.168.1.1")

	code, _, _ := f.connect("site.example:443")
	wantStatus(t, code, http.StatusForbidden)
	wantRefusals(t, f.refusals(7), refused(7, "site.example", 443, egress.ReasonPrivate))
	if _, dials, _ := f.recorded(); len(dials) != 0 {
		t.Fatalf("dialed %v although one answer is private", dials)
	}
}

func TestConnectUnresolvableHostRefused(t *testing.T) {
	f := newFixture(t)
	f.scope(siteScope)

	code, _, _ := f.connect("site.example:443")
	wantStatus(t, code, http.StatusForbidden)
	wantRefusals(t, f.refusals(7), refused(7, "site.example", 443, egress.ReasonResolve))
}

func TestConnectDialsTheVettedAddressOnly(t *testing.T) {
	f := newFixture(t)
	f.scope(siteScope)
	f.answer("site.example", "93.184.216.34")

	code, conn, _ := f.connect("site.example:443")
	wantStatus(t, code, http.StatusOK)
	conn.Close()
	lookups, dials, _ := f.recorded()
	if !reflect.DeepEqual(lookups, []string{"site.example"}) {
		t.Fatalf("lookups = %v, want one of site.example", lookups)
	}
	if !reflect.DeepEqual(dials, []string{"93.184.216.34:443"}) {
		t.Fatalf("dials = %v, want the vetted address alone", dials)
	}
}

func TestConnectIPLiteralIsNotResolved(t *testing.T) {
	f := newFixture(t)
	f.scope(egress.Scope{ScanID: 7, Hosts: []string{"93.184.216.34", "10.0.0.5"}, Ports: []int{443}})

	code, conn, _ := f.connect("93.184.216.34:443")
	wantStatus(t, code, http.StatusOK)
	conn.Close()
	code, _, _ = f.connect("10.0.0.5:443")
	wantStatus(t, code, http.StatusForbidden)
	lookups, dials, _ := f.recorded()
	if len(lookups) != 0 || !reflect.DeepEqual(dials, []string{"93.184.216.34:443"}) {
		t.Fatalf("lookups %v and dials %v, want no lookup and the public literal dialed", lookups, dials)
	}
	wantRefusals(t, f.refusals(7), refused(7, "10.0.0.5", 443, egress.ReasonPrivate))
}

func TestConnectMalformedTargetIsABadRequest(t *testing.T) {
	f := newFixture(t)
	f.scope(siteScope)
	f.answer("site.example", "93.184.216.34")

	for _, target := range []string{"site.example", "site.example:0", "site.example:65536", ":443", strings.Repeat("a", 254) + ":443"} {
		t.Run(target, func(t *testing.T) {
			rec := httptest.NewRecorder()
			f.proxy.ServeHTTP(rec, httptest.NewRequest(http.MethodConnect, target, nil))
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("CONNECT %s = %d, want 400", target, rec.Code)
			}
		})
	}
	wantRefusals(t, f.refusals(7))
	if lookups, dials, _ := f.recorded(); len(lookups)+len(dials) != 0 {
		t.Fatalf("a malformed target was resolved %v or dialed %v", lookups, dials)
	}
}

func TestNoScopeRefusesEverything(t *testing.T) {
	f := newFixture(t)
	f.answer("site.example", "93.184.216.34")

	code, _, _ := f.connect("site.example:443")
	wantStatus(t, code, http.StatusForbidden)
	code, _, body := f.get("http://site.example/x", nil)
	wantStatus(t, code, http.StatusForbidden)
	if !strings.Contains(body, egress.ReasonNoScan) {
		t.Fatalf("body = %q, want the reason %q", body, egress.ReasonNoScan)
	}
	entries, err := os.ReadDir(f.logDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("refusal directory holds %v with no scan running", entries)
	}
	if !strings.Contains(f.log.String(), `"reason":"no scan running"`) {
		t.Fatalf("the no-scan refusal is not logged:\n%s", f.log)
	}
	if lookups, dials, _ := f.recorded(); len(lookups)+len(dials) != 0 {
		t.Fatalf("resolved %v or dialed %v with no scan running", lookups, dials)
	}
}

func TestPlainHTTPForwardedInScope(t *testing.T) {
	f := newFixture(t)
	f.scope(siteScope)
	f.answer("site.example", "93.184.216.34")

	header := http.Header{
		"X-Keep":              {"kept"},
		"Proxy-Authorization": {"Basic c2Vjcg=="},
		"Proxy-Something":     {"x"},
		"Connection":          {"X-Hop"},
		"X-Hop":               {"dropped"},
		"Keep-Alive":          {"timeout=5"},
		// An empty User-Agent makes the client send none.
		"User-Agent": {""},
	}
	code, _, body := f.get("http://site.example/x?q=1", header)
	wantStatus(t, code, http.StatusOK)
	if body != "hello" {
		t.Fatalf("body = %q, want hello", body)
	}
	_, dials, seen := f.recorded()
	if !reflect.DeepEqual(dials, []string{"93.184.216.34:80"}) {
		t.Fatalf("dials = %v, want the vetted address on port 80", dials)
	}
	if len(seen) != 1 {
		t.Fatalf("upstream saw %d requests, want 1", len(seen))
	}
	got := seen[0]
	if got.host != "site.example" || got.path != "/x" || got.header.Get("X-Keep") != "kept" {
		t.Fatalf("upstream saw %+v, want site.example /x with X-Keep", got)
	}
	for _, name := range []string{"Proxy-Authorization", "Proxy-Something", "X-Hop", "Keep-Alive"} {
		if v := got.header.Values(name); len(v) != 0 {
			t.Fatalf("upstream got %s: %v, want it stripped", name, v)
		}
	}
	if v := got.header.Values("User-Agent"); len(v) != 0 {
		t.Fatalf("upstream got User-Agent %v the client never sent", v)
	}
}

func TestPlainHTTPRefusedInSessionScope(t *testing.T) {
	f := newFixture(t)
	s := siteScope
	s.HTTPSOnly = true
	f.scope(s)
	f.answer("site.example", "93.184.216.34")

	code, _, body := f.get("http://site.example/x", nil)
	wantStatus(t, code, http.StatusForbidden)
	if !strings.Contains(body, egress.ReasonPlainHTTP) {
		t.Fatalf("body = %q, want the reason %q", body, egress.ReasonPlainHTTP)
	}
	wantRefusals(t, f.refusals(7), refused(7, "site.example", 80, egress.ReasonPlainHTTP))
	if lookups, dials, seen := f.recorded(); len(lookups)+len(dials)+len(seen) != 0 {
		t.Fatalf("a refused request was resolved %v, dialed %v or forwarded %v", lookups, dials, seen)
	}
}

func TestPlainHTTPPrivateAnswerRefused(t *testing.T) {
	f := newFixture(t)
	f.scope(siteScope)
	f.answer("site.example", "93.184.216.34", "127.0.0.1")

	code, _, _ := f.get("http://site.example/x", nil)
	wantStatus(t, code, http.StatusForbidden)
	wantRefusals(t, f.refusals(7), refused(7, "site.example", 80, egress.ReasonPrivate))
	if _, dials, _ := f.recorded(); len(dials) != 0 {
		t.Fatalf("dialed %v although one answer is loopback", dials)
	}
}

func TestPlainHTTPNeverFollowsRedirects(t *testing.T) {
	f := newFixture(t)
	f.scope(siteScope)
	f.answer("site.example", "93.184.216.34")

	code, header, _ := f.get("http://site.example/redirect", nil)
	wantStatus(t, code, http.StatusFound)
	if loc := header.Get("Location"); loc != "http://10.0.0.1/" {
		t.Fatalf("Location = %q, want the upstream's redirect passed on", loc)
	}
	if _, dials, seen := f.recorded(); len(dials) != 1 || len(seen) != 1 {
		t.Fatalf("dials %v and requests %+v, want one of each", dials, seen)
	}
}

// A pooled connection to a host must not carry a request once a new scope
// leaves the host out.
func TestPlainHTTPChecksTheScopeOnEveryRequest(t *testing.T) {
	f := newFixture(t)
	f.scope(siteScope)
	f.answer("site.example", "93.184.216.34")

	code, _, _ := f.get("http://site.example/x", nil)
	wantStatus(t, code, http.StatusOK)
	f.scope(egress.Scope{ScanID: 8, Hosts: []string{"other.example"}, Ports: []int{80}})
	code, _, _ = f.get("http://site.example/x", nil)
	wantStatus(t, code, http.StatusForbidden)
	wantRefusals(t, f.refusals(8), refused(8, "site.example", 80, egress.ReasonOutOfScope))
	if _, _, seen := f.recorded(); len(seen) != 1 {
		t.Fatalf("upstream saw %d requests, want only the one in scope", len(seen))
	}
}

func TestTestAllowAdmitsOnlyItsCIDR(t *testing.T) {
	f := newFixture(t, func(p *egress.Proxy) { p.TestAllow = netip.MustParsePrefix("10.236.2.0/24") })
	f.scope(egress.Scope{ScanID: 7, Hosts: []string{"target.test", "other.test"}, Ports: []int{443}})
	f.answer("target.test", "10.236.2.7")
	f.answer("other.test", "10.236.3.7")

	code, conn, _ := f.connect("target.test:443")
	wantStatus(t, code, http.StatusOK)
	conn.Close()
	code, _, _ = f.connect("other.test:443")
	wantStatus(t, code, http.StatusForbidden)
	if _, dials, _ := f.recorded(); !reflect.DeepEqual(dials, []string{"10.236.2.7:443"}) {
		t.Fatalf("dials = %v, want only the address inside the test CIDR", dials)
	}
	wantRefusals(t, f.refusals(7), refused(7, "other.test", 443, egress.ReasonPrivate))
}

func TestHealthz(t *testing.T) {
	f := newFixture(t)
	cases := []struct {
		method, target string
		want           int
	}{
		{http.MethodGet, "/healthz", http.StatusOK},
		{http.MethodPost, "/healthz", http.StatusBadRequest},
		{http.MethodGet, "/", http.StatusBadRequest},
		{http.MethodGet, "/healthz/x", http.StatusBadRequest},
	}
	for _, c := range cases {
		rec := httptest.NewRecorder()
		f.proxy.ServeHTTP(rec, httptest.NewRequest(c.method, c.target, nil))
		if rec.Code != c.want {
			t.Fatalf("%s %s = %d, want %d", c.method, c.target, rec.Code, c.want)
		}
	}
}

func TestPrunesOtherScansOnNewScope(t *testing.T) {
	f := newFixture(t)
	for _, id := range []int64{5, 6} {
		if err := egress.AppendRefusal(f.logDir, egress.Refusal{ScanID: id, Host: "old.example", Port: 443, Reason: egress.ReasonOutOfScope}); err != nil {
			t.Fatal(err)
		}
	}
	f.scope(siteScope)

	code, _, _ := f.connect("elsewhere.example:443")
	wantStatus(t, code, http.StatusForbidden)
	entries, err := os.ReadDir(f.logDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "7.jsonl" {
		t.Fatalf("refusal directory holds %v, want only 7.jsonl", entries)
	}
}

func TestRefusalsLoggedOncePerDestination(t *testing.T) {
	f := newFixture(t)
	f.scope(egress.Scope{ScanID: 7, Hosts: []string{"site.example"}, Ports: []int{443}})
	refuse := func(target string) {
		t.Helper()
		rec := httptest.NewRecorder()
		f.proxy.ServeHTTP(rec, httptest.NewRequest(http.MethodConnect, target, nil))
		if rec.Code != http.StatusForbidden {
			t.Fatalf("CONNECT %s = %d, want 403", target, rec.Code)
		}
	}

	refuse("other.example:443")
	refuse("other.example:443")
	refuse("OTHER.example.:443")
	refuse("other.example:8443")
	refuse("site.example:8443")
	wantRefusals(t, f.refusals(7),
		refused(7, "other.example", 443, egress.ReasonOutOfScope),
		refused(7, "other.example", 8443, egress.ReasonOutOfScope),
		refused(7, "site.example", 8443, egress.ReasonPort),
	)

	f.scope(egress.Scope{ScanID: 8, Hosts: []string{"site.example"}, Ports: []int{443}})
	refuse("other.example:443")
	refuse("other.example:443")
	wantRefusals(t, f.refusals(8), refused(8, "other.example", 443, egress.ReasonOutOfScope))
}

// The server refuses a refusal log of more than 10000 records, so egress
// stops writing one there however many hosts a scanner tries.
func TestRefusalLogStopsAtTheServersCeiling(t *testing.T) {
	f := newFixture(t, func(p *egress.Proxy) { p.Logger = slog.New(slog.DiscardHandler) })
	f.scope(siteScope)
	for i := range 10001 {
		rec := httptest.NewRecorder()
		f.proxy.ServeHTTP(rec, httptest.NewRequest(http.MethodConnect, "h"+strconv.Itoa(i)+".example:443", nil))
		if rec.Code != http.StatusForbidden {
			t.Fatalf("CONNECT %d = %d, want 403", i, rec.Code)
		}
	}
	if got := len(f.refusals(7)); got != 10000 {
		t.Fatalf("refusal log holds %d records, want 10000", got)
	}
}

func TestCloseTunnelsEndsEveryTunnel(t *testing.T) {
	f := newFixture(t)
	f.scope(siteScope)
	f.answer("site.example", "93.184.216.34")

	code, _, br := f.connect("site.example:443")
	wantStatus(t, code, http.StatusOK)
	f.proxy.CloseTunnels()
	if _, err := br.ReadByte(); !errors.Is(err, io.EOF) {
		t.Fatalf("read from a closed tunnel = %v, want EOF", err)
	}

	conn, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", f.proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	fmt.Fprint(conn, "CONNECT site.example:443 HTTP/1.1\r\nHost: site.example:443\r\n\r\n")
	if resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect}); err == nil {
		resp.Body.Close()
		t.Fatalf("CONNECT after CloseTunnels answered %s, want the connection closed", resp.Status)
	}
}

// hijackWriter is a ResponseWriter whose Hijack hands over conn, so a test
// can run a tunnel over a net.Pipe inside a synctest bubble.
type hijackWriter struct {
	conn   net.Conn
	header http.Header
	code   int
}

func (w *hijackWriter) Header() http.Header         { return w.header }
func (w *hijackWriter) Write(b []byte) (int, error) { return len(b), nil }
func (w *hijackWriter) WriteHeader(code int)        { w.code = code }
func (w *hijackWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return w.conn, bufio.NewReadWriter(bufio.NewReader(w.conn), bufio.NewWriter(w.conn)), nil
}

type staticResolver map[string][]netip.Addr

func (r staticResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	return r[strings.TrimSuffix(host, ".")], nil
}

// pipeTunnel opens a tunnel to site.example:443 through a new proxy, with
// both of its ends on net.Pipe. It returns the client's and the upstream's
// end, and a channel closed once ServeHTTP returns.
func pipeTunnel(t *testing.T) (client *bufio.Reader, clientConn, upstream net.Conn, served <-chan struct{}) {
	t.Helper()
	dir := t.TempDir()
	scope := filepath.Join(dir, "scope.json")
	if err := egress.WriteScope(scope, siteScope); err != nil {
		t.Fatal(err)
	}
	upProxy, upTest := net.Pipe()
	p := &egress.Proxy{
		ScopePath: scope,
		LogDir:    dir,
		Resolver:  staticResolver{"site.example": {netip.MustParseAddr("93.184.216.34")}},
		Dial: func(context.Context, string, string) (net.Conn, error) {
			return upProxy, nil
		},
		Logger: slog.New(slog.DiscardHandler),
	}
	clientProxy, clientTest := net.Pipe()
	req := httptest.NewRequest(http.MethodConnect, "site.example:443", nil)
	done := make(chan struct{})
	go func() {
		defer close(done)
		p.ServeHTTP(&hijackWriter{conn: clientProxy, header: http.Header{}}, req)
	}()
	br := bufio.NewReader(clientTest)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	wantStatus(t, resp.StatusCode, http.StatusOK)
	return br, clientTest, upTest, done
}

func wantOpen(t *testing.T, served <-chan struct{}) {
	t.Helper()
	synctest.Wait()
	select {
	case <-served:
		t.Fatal("the tunnel closed early")
	default:
	}
}

func wantClosed(t *testing.T, client *bufio.Reader, upstream net.Conn, served <-chan struct{}) {
	t.Helper()
	synctest.Wait()
	select {
	case <-served:
	default:
		t.Fatal("the tunnel is still open")
	}
	if _, err := client.ReadByte(); !errors.Is(err, io.EOF) {
		t.Fatalf("client read = %v, want EOF", err)
	}
	if _, err := upstream.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("upstream read = %v, want EOF", err)
	}
}

// send writes b on from while the test reads it at the other end through to.
func send(t *testing.T, from net.Conn, to io.Reader, b byte) {
	t.Helper()
	go from.Write([]byte{b})
	got := make([]byte, 1)
	if _, err := io.ReadFull(to, got); err != nil || got[0] != b {
		t.Fatalf("read %q, %v, want %q", got, err, b)
	}
}

func TestTunnelClosesAfterFiveIdleMinutes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, clientConn, upstream, served := pipeTunnel(t)

		time.Sleep(4 * time.Minute)
		wantOpen(t, served)
		send(t, clientConn, upstream, 'a')
		time.Sleep(4*time.Minute + 59*time.Second)
		wantOpen(t, served)
		time.Sleep(2 * time.Second)
		wantClosed(t, client, upstream, served)
	})
}

func TestTunnelMovingOneWayStaysOpen(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, _, upstream, served := pipeTunnel(t)

		for range 6 {
			time.Sleep(2 * time.Minute)
			send(t, upstream, client, 'b')
		}
		wantOpen(t, served)
		time.Sleep(5*time.Minute + time.Second)
		wantClosed(t, client, upstream, served)
	})
}

func TestTunnelEndsWhenEitherSideCloses(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, clientConn, upstream, served := pipeTunnel(t)

		send(t, upstream, client, 'c')
		clientConn.Close()
		synctest.Wait()
		select {
		case <-served:
		default:
			t.Fatal("the tunnel is still open after the client left")
		}
		if _, err := upstream.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Fatalf("upstream read = %v, want EOF", err)
		}
	})
}
