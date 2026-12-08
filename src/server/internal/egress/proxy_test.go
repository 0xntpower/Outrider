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
	"syscall"
	"testing"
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
	uri    string
	header http.Header
}

// fixture runs a proxy on a real loopback server. Its resolver answers from
// answers, and its dialer records the address it was asked for and connects
// every dial to target instead, the upstream test server unless dialTo names
// another.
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
	target  string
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
	f.target = f.upstream.Listener.Addr().String()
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
	f.seen = append(f.seen, seenRequest{host: r.Host, path: r.URL.Path, uri: r.RequestURI, header: r.Header.Clone()})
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
	target := f.target
	f.mu.Unlock()
	return (&net.Dialer{}).DialContext(ctx, network, target)
}

// dialTo connects every later dial to target.
func (f *fixture) dialTo(target string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.target = target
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

// nuclei's raw requests (rawhttp v0.1.91) read the CONNECT reply's status
// line and then wait for five more bytes before they read its headers. A
// reply of the status line and a blank line has only two, so the client
// waits until the site closes the silent connection (about 15 s on
// Cloudflare) and the request fails with EOF. The upstream here is silent
// until it gets a request, as a TLS server is until it gets a ClientHello.
func TestConnectReplyLetsAClientPeekPastTheStatusLine(t *testing.T) {
	f := newFixture(t)
	f.scope(siteScope)
	f.answer("site.example", "93.184.216.34")

	conn, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", f.proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	// rawhttp's CONNECT, which carries no Host header.
	fmt.Fprint(conn, "CONNECT site.example:443 HTTP/1.1\r\n\r\n")
	br := bufio.NewReader(conn)
	if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	status, err := br.ReadString('\n')
	if err != nil || !strings.HasPrefix(status, "HTTP/1.1 200 ") {
		t.Fatalf("status line = %q, %v, want HTTP/1.1 200", status, err)
	}
	if peeked, err := br.Peek(5); err != nil {
		t.Fatalf("five bytes after the status line with a silent upstream: %q, %v", peeked, err)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("reading the reply's headers: %v", err)
		}
		if line == "\r\n" {
			break
		}
	}
	if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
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
	f.getUnanswered("http://site.example/x")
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

// A Tor scan's scope in the direct lane would send the scan out from the
// install's own address, so direct mode refuses everything under it.
func TestDirectModeRefusesATorScope(t *testing.T) {
	f := newFixture(t)
	f.scope(torScope)
	f.answer("site.example", "93.184.216.34")

	code, _, _ := f.connect("site.example:443")
	wantStatus(t, code, http.StatusForbidden)
	f.getUnanswered("http://site.example/x")
	wantRefusals(t, f.refusals(7),
		refused(7, "site.example", 443, egress.ReasonTorScope),
		refused(7, "site.example", 80, egress.ReasonTorScope),
	)
	if lookups, dials, _ := f.recorded(); len(lookups)+len(dials) != 0 {
		t.Fatalf("resolved %v or dialed %v under a Tor scope", lookups, dials)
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

	f.getUnanswered("http://site.example/x")
	wantRefusals(t, f.refusals(7), refused(7, "site.example", 80, egress.ReasonPlainHTTP))
	if lookups, dials, seen := f.recorded(); len(lookups)+len(dials)+len(seen) != 0 {
		t.Fatalf("a refused request was resolved %v, dialed %v or forwarded %v", lookups, dials, seen)
	}
}

func TestPlainHTTPPrivateAnswerRefused(t *testing.T) {
	f := newFixture(t)
	f.scope(siteScope)
	f.answer("site.example", "93.184.216.34", "127.0.0.1")

	f.getUnanswered("http://site.example/x")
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
	f.getUnanswered("http://site.example/x")
	wantRefusals(t, f.refusals(8), refused(8, "site.example", 80, egress.ReasonOutOfScope))
	if _, _, seen := f.recorded(); len(seen) != 1 {
		t.Fatalf("upstream saw %d requests, want only the one in scope", len(seen))
	}
}

// A start URL's host and port that egress cannot connect to cuts the scan's
// coverage as a refusal does, so it goes into the scan's log too, once, as
// unreachable. Another port the scope admits, 80 beside an https start URL,
// serves nothing the owner named, and nothing there is no gap. Either way a
// CONNECT gets a 502 and a plain HTTP request no answer.
func TestUnreachableTargetIsLogged(t *testing.T) {
	f := newFixture(t, func(p *egress.Proxy) {
		p.Dial = func(context.Context, string, string) (net.Conn, error) {
			return nil, syscall.ECONNREFUSED
		}
	})
	s := siteScope
	s.Targets = []string{"site.example:443"}
	f.scope(s)
	f.answer("site.example", "93.184.216.34")

	for range 2 {
		f.getUnanswered("http://site.example/x")
		code, _, _ := f.connect("site.example:443")
		wantStatus(t, code, http.StatusBadGateway)
	}
	wantRefusals(t, f.refusals(7), refused(7, "site.example", 443, egress.ReasonUnreachable))
}

// unanswered sends request to the proxy as it is written and fails the test
// unless egress closes the connection without a byte of an answer, as a site
// that refuses the connection leaves a client.
func (f *fixture) unanswered(request string) {
	f.t.Helper()
	conn, err := (&net.Dialer{}).DialContext(f.t.Context(), "tcp", f.proxyAddr)
	if err != nil {
		f.t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		f.t.Fatal(err)
	}
	if _, err := io.WriteString(conn, request); err != nil {
		f.t.Fatal(err)
	}
	got, err := io.ReadAll(conn)
	if len(got) != 0 || (err != nil && !errors.Is(err, syscall.ECONNRESET)) {
		f.t.Fatalf("egress answered %q, %v to %q, want the connection closed without an answer", got, err, request)
	}
}

// getUnanswered is unanswered for GET target in absolute form.
func (f *fixture) getUnanswered(target string) {
	f.t.Helper()
	u, err := url.Parse(target)
	if err != nil {
		f.t.Fatal(err)
	}
	f.unanswered("GET " + target + " HTTP/1.1\r\nHost: " + u.Host + "\r\n\r\n")
}

// switchingUpstream answers every request with 101 Switching Protocols, which
// egress never asked for, and returns its address.
func switchingUpstream(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		conn, brw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Errorf("hijack: %v", err)
			return
		}
		defer conn.Close()
		brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: x\r\n\r\n")
		brw.Flush()
	}))
	t.Cleanup(srv.Close)
	return srv.Listener.Addr().String()
}

// 0.3.1 R1: a scanner reads whatever answers a plain HTTP request as the
// site's own page, and reported egress's 502 for a dead site as the site's
// missing security headers. So egress writes no answer of its own to a request
// in absolute form, in either mode: whatever it refuses or cannot carry, the
// client finds the connection closed without a byte, as a site that refuses
// connections leaves it, and counts no answer. A start URL's host and port
// egress cannot reach still goes into the scan's refusal log as unreachable.
func TestPlainHTTPEgressCannotCarryGetsNoAnswer(t *testing.T) {
	refusing := func(p *egress.Proxy) {
		p.Dial = func(context.Context, string, string) (net.Conn, error) { return nil, syscall.ECONNREFUSED }
	}
	session := siteScope
	session.HTTPSOnly = true
	unreachable := siteScope
	unreachable.Targets = []string{"site.example:80"}
	cases := []struct {
		name    string
		opts    []func(*egress.Proxy)
		scope   *egress.Scope
		answers []string
		request string
		want    []egress.Refusal
	}{
		{name: "the site refuses the connection", opts: []func(*egress.Proxy){refusing}, scope: &unreachable,
			answers: []string{"93.184.216.34"}, request: "http://site.example/x",
			want: []egress.Refusal{refused(7, "site.example", 80, egress.ReasonUnreachable)}},
		{name: "out of scope", scope: &siteScope, request: "http://elsewhere.example/x",
			want: []egress.Refusal{refused(7, "elsewhere.example", 80, egress.ReasonOutOfScope)}},
		{name: "a port the scope lacks", scope: &siteScope, request: "http://site.example:8080/x",
			want: []egress.Refusal{refused(7, "site.example", 8080, egress.ReasonPort)}},
		{name: "plain http in a session scan", scope: &session, request: "http://site.example/x",
			want: []egress.Refusal{refused(7, "site.example", 80, egress.ReasonPlainHTTP)}},
		{name: "a private address", scope: &siteScope, answers: []string{"10.0.0.5"}, request: "http://site.example/x",
			want: []egress.Refusal{refused(7, "site.example", 80, egress.ReasonPrivate)}},
		{name: "no name", scope: &siteScope, request: "http://site.example/x",
			want: []egress.Refusal{refused(7, "site.example", 80, egress.ReasonResolve)}},
		{name: "no scan running", request: "http://site.example/x"},
		{name: "a tor scope", scope: &torScope, request: "http://site.example/x",
			want: []egress.Refusal{refused(7, "site.example", 80, egress.ReasonTorScope)}},
		{name: "port 0", scope: &siteScope, request: "http://site.example:0/x"},
		{name: "an https URL", scope: &siteScope, request: "https://site.example/x"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t, c.opts...)
			if c.scope != nil {
				f.scope(*c.scope)
			}
			f.answer("site.example", c.answers...)
			f.getUnanswered(c.request)
			wantRefusals(t, f.refusals(7), c.want...)
			if _, _, seen := f.recorded(); len(seen) != 0 {
				t.Fatalf("upstream saw %+v", seen)
			}
		})
	}
	t.Run("an unreadable scope", func(t *testing.T) {
		f := newFixture(t)
		if err := os.WriteFile(f.scopePath, []byte("{"), 0o600); err != nil {
			t.Fatal(err)
		}
		f.getUnanswered("http://site.example/x")
	})
	t.Run("an upgrade egress never asked for", func(t *testing.T) {
		f := newFixture(t)
		f.scope(siteScope)
		f.answer("site.example", "93.184.216.34")
		f.dialTo(switchingUpstream(t))
		f.getUnanswered("http://site.example/x")
	})
	t.Run("tor: Tor refuses the connection", func(t *testing.T) {
		f, fake := newTorFixture(t)
		fake.refuse()
		s := torScope
		s.Targets = []string{"site.example:80"}
		f.scope(s)
		f.getUnanswered("http://site.example/x")
		wantRefusals(t, f.refusals(7), refused(7, "site.example", 80, egress.ReasonUnreachable))
	})
	t.Run("tor: out of scope", func(t *testing.T) {
		f, fake := newTorFixture(t)
		f.scope(torScope)
		f.getUnanswered("http://elsewhere.example/x")
		wantRefusals(t, f.refusals(7), refused(7, "elsewhere.example", 80, egress.ReasonOutOfScope))
		wantSOCKS(t, fake, 0)
	})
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

// modes are the proxy's two modes, each with the scope of a scan in that
// mode. Each makes a fixture that reaches site.example at the fixture's
// upstream server, and returns a way to point it at another address instead.
var modes = []struct {
	name  string
	scope egress.Scope
	new   func(t *testing.T) (f *fixture, upstreamTo func(address string))
}{
	{"direct", siteScope, func(t *testing.T) (*fixture, func(string)) {
		f := newFixture(t)
		f.answer("site.example", "93.184.216.34")
		return f, f.dialTo
	}},
	{"tor", torScope, func(t *testing.T) (*fixture, func(string)) {
		f, fake := newTorFixture(t)
		return f, fake.forwardTo
	}},
}

// raw sends request to the proxy as it is written and returns the answer.
func (f *fixture) raw(request string) (int, string) {
	f.t.Helper()
	conn, err := (&net.Dialer{}).DialContext(f.t.Context(), "tcp", f.proxyAddr)
	if err != nil {
		f.t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		f.t.Fatal(err)
	}
	if _, err := io.WriteString(conn, request); err != nil {
		f.t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		f.t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		f.t.Fatal(err)
	}
	return resp.StatusCode, string(body)
}

// T4: what the site receives of a plain HTTP request is what the client sent,
// less what belongs to the client's hop to egress, in either mode.
func TestForwardedRequestIsTheClients(t *testing.T) {
	const sent = "GET http://site.example/x?q=1 HTTP/1.1\r\n" +
		"Host: site.example\r\n" +
		"Accept: text/html\r\n" +
		"Accept-Language: en-US\r\n" +
		"Cookie: a=b\r\n" +
		"X-Keep: kept\r\n" +
		"X-Keep: twice\r\n" +
		"Proxy-Authorization: Basic c2Vjcg==\r\n" +
		"Proxy-Connection: keep-alive\r\n" +
		"Connection: X-Hop, close\r\n" +
		"X-Hop: dropped\r\n" +
		"Keep-Alive: timeout=5\r\n" +
		"Te: trailers\r\n" +
		"\r\n"
	want := seenRequest{host: "site.example", path: "/x", uri: "/x?q=1", header: http.Header{
		"Accept":          {"text/html"},
		"Accept-Language": {"en-US"},
		"Cookie":          {"a=b"},
		"X-Keep":          {"kept", "twice"},
	}}
	for _, m := range modes {
		t.Run(m.name, func(t *testing.T) {
			f, _ := m.new(t)
			f.scope(m.scope)

			code, body := f.raw(sent)
			wantStatus(t, code, http.StatusOK)
			if body != "hello" {
				t.Fatalf("body = %q, want hello", body)
			}
			if _, _, seen := f.recorded(); len(seen) != 1 || !reflect.DeepEqual(seen[0], want) {
				t.Fatalf("upstream saw %+v, want %+v", seen, want)
			}
		})
	}
}

// R14: a plain HTTP request for a host that is not ASCII is refused as
// malformed in either mode, even when the scope holds the host's xn-- form,
// and reaches nothing. The xn-- form itself, in any case, is admitted and is
// the name dialed.
func TestForwardAdmitsAHostOnlyInASCII(t *testing.T) {
	t.Run("direct", func(t *testing.T) {
		f := newFixture(t)
		f.answer("xn--site-rwc.example", "93.184.216.34")
		forwardIDN(t, f, siteScope)
		if lookups, _, _ := f.recorded(); !reflect.DeepEqual(lookups, []string{"xn--site-rwc.example"}) {
			t.Fatalf("lookups = %v, want xn--site-rwc.example alone", lookups)
		}
	})
	t.Run("tor", func(t *testing.T) {
		f, fake := newTorFixture(t)
		s := forwardIDN(t, f, torScope)
		wantSOCKS(t, fake, 1, throughTor(s, socksName, "xn--site-rwc.example", 80))
	})
}

// forwardIDN adds xn--site-rwc.example to s and wants a plain HTTP request
// for each of the reviewer's three forms of that name refused as malformed,
// the two in absolute form with no answer and the one in origin form with a
// 400, and nothing resolved, dialed, sent or logged as a refusal. Then it
// wants a request for the xn-- form, in upper case, admitted and sent once.
// It returns the scope.
func forwardIDN(t *testing.T, f *fixture, s egress.Scope) egress.Scope {
	t.Helper()
	s.Hosts = []string{"site.example", "xn--site-rwc.example"}
	f.scope(s)
	for _, target := range []string{"http://s\u0130te.example/x", "http://s%C4%B0te.example/x"} {
		f.unanswered("GET " + target + " HTTP/1.1\r\nHost: site.example\r\n\r\n")
	}
	code, _ := f.raw("GET //s\u0130te.example/x HTTP/1.1\r\nHost: site.example\r\n\r\n")
	wantStatus(t, code, http.StatusBadRequest)
	wantRefusals(t, f.refusals(7))
	if lookups, dials, seen := f.recorded(); len(lookups)+len(dials)+len(seen) != 0 {
		t.Fatalf("resolved %v, dialed %v and sent %+v for a host that is not ASCII", lookups, dials, seen)
	}

	code, _ = f.raw("GET http://XN--SITE-RWC.example/x HTTP/1.1\r\nHost: site.example\r\n\r\n")
	wantStatus(t, code, http.StatusOK)
	if _, _, seen := f.recorded(); len(seen) != 1 {
		t.Fatalf("upstream saw %+v, want one request", seen)
	}
	return s
}

// rawUpstream accepts one connection on loopback, reads n bytes from it,
// delivers what it read on got, answers reply and closes. It returns its
// address.
func rawUpstream(t *testing.T, n int, reply string, got chan<- string) string {
	t.Helper()
	ln := listenLoopback(t)
	var served sync.WaitGroup
	t.Cleanup(func() {
		ln.Close()
		served.Wait()
	})
	served.Go(func() {
		conn, err := ln.Accept()
		if err != nil {
			// The test ended first.
			return
		}
		defer conn.Close()
		if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
			got <- err.Error()
			return
		}
		b := make([]byte, n)
		k, err := io.ReadFull(conn, b)
		got <- string(b[:k])
		if err == nil {
			io.WriteString(conn, reply)
		}
	})
	return ln.Addr().String()
}

func listenLoopback(t *testing.T) net.Listener {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return ln
}

// T4: a tunnel carries the client's bytes to the site and the site's back
// unchanged, in either mode, those the client sent with its CONNECT too.
func TestTunnelCarriesTheClientsBytes(t *testing.T) {
	const (
		first = "\x16\x03\x01\x00\x05hel"
		rest  = "lo\r\n\r\n\x00\xffend"
		reply = "\x16\x03\x03\x00\x02ok\x00\xff\r\n"
	)
	for _, m := range modes {
		t.Run(m.name, func(t *testing.T) {
			f, upstreamTo := m.new(t)
			f.scope(m.scope)
			got := make(chan string, 1)
			upstreamTo(rawUpstream(t, len(first)+len(rest), reply, got))

			conn, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", f.proxyAddr)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
				t.Fatal(err)
			}
			fmt.Fprintf(conn, "CONNECT site.example:443 HTTP/1.1\r\nHost: site.example:443\r\n\r\n%s", first)
			br := bufio.NewReader(conn)
			resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
			if err != nil {
				t.Fatalf("CONNECT: %v", err)
			}
			resp.Body.Close()
			wantStatus(t, resp.StatusCode, http.StatusOK)
			if _, err := io.WriteString(conn, rest); err != nil {
				t.Fatal(err)
			}
			back, err := io.ReadAll(br)
			if err != nil {
				t.Fatalf("read the site's answer: %v", err)
			}
			if string(back) != reply {
				t.Fatalf("the client got %q, want %q", back, reply)
			}
			if up := <-got; up != first+rest {
				t.Fatalf("the site got %q, want %q", up, first+rest)
			}
		})
	}
}
