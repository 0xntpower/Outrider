package egress_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"outrider/internal/egress"
	"outrider/internal/platform/safego"
)

// capMark is a block page's mark, which probeSite puts at the end of a body.
const capMark = `<div id="px-captcha"></div>`

// probeRedirects are the 302s probeSite answers, by path, each Location
// written as given: a chain whose second hop leaves the site, the three IDN
// forms of site.example a review found the transport dials as
// xn--site-rwc.example, and that xn-- form itself.
var probeRedirects = map[string]string{
	"/hop/1":        "/hop/2",
	"/hop/2":        "https://elsewhere.example/y",
	"/idn/raw":      "https://s\u0130te.example/x",
	"/idn/escaped":  "https://s%C4%B0te.example/x",
	"/idn/relative": "//s\u0130te.example/x",
	"/idn/puny":     "https://xn--site-rwc.example/x",
}

// probeSite is a TLS site. /a answers the recorded Cloudflare challenge,
// /moved a 301 to /a, /away a 302 to another site, /loop a 302 to itself, each
// of probeRedirects its 302, /big a 403 whose capMark ends past the first 256
// KiB of its body and /edge one whose capMark ends at 256 KiB. A path under
// /hold answers once release is called, and every other path answers a plain
// page. It records every request.
type probeSite struct {
	srv  *httptest.Server
	held chan struct{}
	once sync.Once

	mu   sync.Mutex
	seen []seenRequest
}

func startProbeSite(t *testing.T) *probeSite {
	t.Helper()
	status, header, body := blockFixture(t, "cloudflare-challenge")
	s := &probeSite{held: make(chan struct{})}
	s.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.seen = append(s.seen, seenRequest{host: r.Host, path: r.URL.Path, uri: r.RequestURI, header: r.Header.Clone()})
		s.mu.Unlock()
		switch {
		case r.URL.Path == "/a":
			maps.Copy(w.Header(), header)
			w.WriteHeader(status)
			w.Write(body)
		case r.URL.Path == "/moved":
			http.Redirect(w, r, "/a", http.StatusMovedPermanently)
		case r.URL.Path == "/away":
			http.Redirect(w, r, "https://elsewhere.example/x", http.StatusFound)
		case r.URL.Path == "/loop":
			http.Redirect(w, r, "/loop", http.StatusFound)
		case r.URL.Path == "/big":
			w.WriteHeader(http.StatusForbidden)
			io.WriteString(w, strings.Repeat("a", 256<<10)+capMark)
		case r.URL.Path == "/edge":
			w.WriteHeader(http.StatusForbidden)
			io.WriteString(w, strings.Repeat("a", 256<<10-len(capMark))+capMark)
		case probeRedirects[r.URL.Path] != "":
			w.Header().Set("Location", probeRedirects[r.URL.Path])
			w.WriteHeader(http.StatusFound)
		case strings.HasPrefix(r.URL.Path, "/hold/"):
			select {
			case <-s.held:
			case <-r.Context().Done():
			}
			io.WriteString(w, "hello")
		default:
			io.WriteString(w, "hello")
		}
	}))
	t.Cleanup(s.srv.Close)
	// Before Close, which waits for every handler.
	t.Cleanup(s.release)
	return s
}

// release lets the requests under /hold answer, and every later one.
func (s *probeSite) release() {
	s.once.Do(func() { close(s.held) })
}

func (s *probeSite) requests() []seenRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slicesClone(s.seen)
}

// paths are the paths of the requests the site saw, in the order it saw them.
func (s *probeSite) paths() []string {
	seen := s.requests()
	paths := make([]string, 0, len(seen))
	for _, r := range seen {
		paths = append(paths, r.path)
	}
	return paths
}

// waitRequests fails the test unless the site sees n requests within ten
// seconds.
func (s *probeSite) waitRequests(t *testing.T, n int) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for len(s.requests()) < n {
		if time.Now().After(deadline) {
			t.Fatalf("the site saw %v, want %d requests", s.paths(), n)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// runProbes runs f's proxy's probes, polling every 10 ms, until the test
// ends.
func runProbes(t *testing.T, f *fixture) {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- f.proxy.RunProbes(t.Context(), 10*time.Millisecond) }()
	// t.Context ends before the cleanups run.
	t.Cleanup(func() {
		if err := <-done; err != nil {
			t.Errorf("RunProbes = %v", err)
		}
	})
}

// probeFile is the server's side of f's probes.
func (f *fixture) probeFile() egress.ProbeFile {
	return egress.ProbeFile{Dir: filepath.Dir(f.scopePath), LogDir: f.logDir, Poll: 10 * time.Millisecond}
}

// probe asks f's proxy for the start probe of scanID's urls, as the server
// does, and returns the results.
func (f *fixture) probe(scanID int64, urls ...string) []egress.ProbeResult {
	f.t.Helper()
	return f.probeRound(scanID, egress.ProbeStart, urls...)
}

func (f *fixture) probeRound(scanID int64, round egress.ProbeRound, urls ...string) []egress.ProbeResult {
	f.t.Helper()
	ctx, cancel := context.WithTimeout(f.t.Context(), 20*time.Second)
	defer cancel()
	results, err := f.probeFile().Probe(ctx, scanID, round, urls)
	if err != nil {
		f.t.Fatalf("Probe: %v", err)
	}
	return results
}

// newProbeFixture is a fixture in Tor mode under torScope whose fake SOCKS
// server forwards to a probeSite, with its probes running.
func newProbeFixture(t *testing.T) (*fixture, *fakeSOCKS, *probeSite) {
	t.Helper()
	f, fake := newTorFixture(t)
	site := startProbeSite(t)
	fake.forwardTo(site.srv.Listener.Addr().String())
	f.scope(torScope)
	runProbes(t, f)
	return f, fake, site
}

// probeThroughTor is the CONNECT a probe of site.example over HTTPS sends
// with password.
func probeThroughTor(password string) socksRequest {
	r := throughTor(torScope, socksName, "site.example", 443)
	r.password = password
	return r
}

func wantResults(t *testing.T, got []egress.ProbeResult, want ...egress.ProbeResult) {
	t.Helper()
	if want == nil {
		want = []egress.ProbeResult{}
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("probe results = %+v, want %+v", got, want)
	}
}

// waitGone fails the test unless path is removed within ten seconds.
func waitGone(t *testing.T, path string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		_, err := os.Stat(path)
		if errors.Is(err, fs.ErrNotExist) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s is still there: %v", path, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestRunProbesFetchesThroughTorAndWritesVerdicts(t *testing.T) {
	f, fake, site := newProbeFixture(t)
	stale := filepath.Join(f.logDir, egress.ProbeResultName(6, egress.ProbeEnd))
	if err := os.WriteFile(stale, []byte("[]"), 0o600); err != nil {
		t.Fatal(err)
	}

	got := f.probe(7, "https://site.example/a", "https://site.example/b")
	wantResults(t, got,
		egress.ProbeResult{URL: "https://site.example/a", Blocked: true, Status: http.StatusForbidden, Reason: "cloudflare challenge"},
		egress.ProbeResult{URL: "https://site.example/b", Status: http.StatusOK},
	)
	wantSOCKS(t, fake, 2, probeThroughTor("probe"), probeThroughTor("probe"))
	seen := site.requests()
	if len(seen) != 2 {
		t.Fatalf("the site saw %d requests, want 2", len(seen))
	}
	for _, r := range seen {
		if ua := r.header.Get("User-Agent"); !strings.HasPrefix(ua, "Mozilla/5.0 (") || r.header.Get("Accept") != "text/html" {
			t.Fatalf("probe of %s sent User-Agent %q and Accept %q, want a browser's and text/html", r.path, ua, r.header.Get("Accept"))
		}
	}
	if _, err := os.Stat(filepath.Join(f.logDir, egress.ProbeResultName(7, egress.ProbeStart))); err != nil {
		t.Fatalf("scan 7's result file: %v", err)
	}
	waitGone(t, stale)
}

// A probe that gets no answer tries once more on a circuit of its own, and
// one that gets none then counts as blocked.
func TestRunProbesRetriesOnceBeforeNoAnswer(t *testing.T) {
	t.Run("the retry answers", func(t *testing.T) {
		f, fake, _ := newProbeFixture(t)
		fake.refuseFirst(1)
		got := f.probe(7, "https://site.example/b")
		wantResults(t, got, egress.ProbeResult{URL: "https://site.example/b", Status: http.StatusOK})
		wantSOCKS(t, fake, 2, probeThroughTor("probe"), probeThroughTor("probe-retry"))
	})
	t.Run("neither answers", func(t *testing.T) {
		f, fake, _ := newProbeFixture(t)
		fake.refuse()
		got := f.probe(7, "https://site.example/b")
		wantResults(t, got, egress.ProbeResult{URL: "https://site.example/b", Blocked: true, Reason: "no answer through Tor"})
		wantSOCKS(t, fake, 2, probeThroughTor("probe"), probeThroughTor("probe-retry"))
	})
}

// R9: egress fetches no URL the scope does not admit, and still gives it a row
// that says why, so a round the scope refuses whole is never empty.
func TestRunProbesSkipsAURLTheScopeDoesNotAdmit(t *testing.T) {
	f, fake, site := newProbeFixture(t)
	got := f.probe(7,
		"https://elsewhere.example/",
		"https://site.example:8443/",
		"ftp://site.example/",
		"://site.example/",
		"https://site.example/b",
	)
	wantResults(t, got,
		egress.ProbeResult{URL: "https://elsewhere.example/", Reason: egress.ReasonOutOfScope},
		egress.ProbeResult{URL: "https://site.example:8443/", Reason: egress.ReasonPort},
		egress.ProbeResult{URL: "ftp://site.example/", Reason: "not a valid http or https URL"},
		egress.ProbeResult{URL: "://site.example/", Reason: "not a valid http or https URL"},
		egress.ProbeResult{URL: "https://site.example/b", Status: http.StatusOK},
	)
	wantSOCKS(t, fake, 1, probeThroughTor("probe"))
	if paths := site.paths(); !reflect.DeepEqual(paths, []string{"/b"}) {
		t.Fatalf("the site saw %v, want /b alone", paths)
	}

	got = f.probeRound(7, egress.ProbeEnd, "https://elsewhere.example/")
	wantResults(t, got, egress.ProbeResult{URL: "https://elsewhere.example/", Reason: egress.ReasonOutOfScope})
}

func TestRunProbesIgnoresARequestForAnotherScan(t *testing.T) {
	f, fake, _ := newProbeFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
	defer cancel()
	if _, err := f.probeFile().Probe(ctx, 8, egress.ProbeStart, []string{"https://site.example/b"}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Probe for scan 8 under scan 7's scope = %v, want the deadline", err)
	}
	wantSOCKS(t, fake, 0)
	if _, err := os.Stat(filepath.Join(f.logDir, egress.ProbeResultName(8, egress.ProbeStart))); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("scan 8's result file: %v, want none", err)
	}
}

// R8: a redirect within the scope is followed with the same credentials, the
// page it leads to is judged, and Location names where the URL redirected.
// The redirect here is relative.
func TestRunProbesJudgesWhereARedirectWithinTheScopeLeads(t *testing.T) {
	f, fake, site := newProbeFixture(t)
	got := f.probe(7, "https://site.example/moved")
	wantResults(t, got, egress.ProbeResult{
		URL: "https://site.example/moved", Blocked: true, Status: http.StatusForbidden,
		Reason: "cloudflare challenge", Location: "https://site.example/a",
	})
	wantSOCKS(t, fake, 2, probeThroughTor("probe"), probeThroughTor("probe"))
	if paths := site.paths(); !reflect.DeepEqual(paths, []string{"/moved", "/a"}) {
		t.Fatalf("the site saw %v, want /moved then /a", paths)
	}
}

// R8 and Plan A R28: a redirect to a host the scope does not admit ends the
// probe, which judges the redirect and names its target, and egress sends
// nothing to that host.
func TestRunProbesStopsAtARedirectTheScopeRefuses(t *testing.T) {
	f, fake, site := newProbeFixture(t)
	got := f.probe(7, "https://site.example/away")
	wantResults(t, got, egress.ProbeResult{URL: "https://site.example/away", Status: http.StatusFound, Location: "https://elsewhere.example/x"})
	wantSOCKS(t, fake, 1, probeThroughTor("probe"))
	if paths := site.paths(); !reflect.DeepEqual(paths, []string{"/away"}) {
		t.Fatalf("the site saw %v, want /away alone", paths)
	}
}

// R13: Location is the last redirect target the probe saw, here the one its
// second hop leads off the scope to.
func TestRunProbesNamesTheLastRedirectItSaw(t *testing.T) {
	f, fake, site := newProbeFixture(t)
	got := f.probe(7, "https://site.example/hop/1")
	wantResults(t, got, egress.ProbeResult{URL: "https://site.example/hop/1", Status: http.StatusFound, Location: "https://elsewhere.example/y"})
	wantSOCKS(t, fake, 2, probeThroughTor("probe"), probeThroughTor("probe"))
	if paths := site.paths(); !reflect.DeepEqual(paths, []string{"/hop/1", "/hop/2"}) {
		t.Fatalf("the site saw %v, want /hop/1 then /hop/2", paths)
	}
}

// resolved is location as a probe resolves it against the URL that redirected.
func resolved(t *testing.T, base, location string) string {
	t.Helper()
	u, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	target, err := u.Parse(location)
	if err != nil {
		t.Fatal(err)
	}
	return target.String()
}

// R14: a redirect to a host that is not ASCII ends the probe, which judges the
// redirect, even when the scope holds the host's xn-- form, since egress takes
// no name it would have to convert. So no request reaches any host but the
// site. A redirect to the xn-- form itself is followed when the scope admits
// it, and goes to that name.
func TestRunProbesFollowsARedirectOnlyToAnASCIIHost(t *testing.T) {
	f, fake, site := newProbeFixture(t)
	s := torScope
	s.Hosts = []string{"site.example", "xn--site-rwc.example"}
	f.scope(s)
	paths := []string{"/idn/raw", "/idn/escaped", "/idn/relative"}
	urls := make([]string, 0, len(paths))
	want := make([]egress.ProbeResult, 0, len(paths))
	for _, path := range paths {
		u := "https://site.example" + path
		urls = append(urls, u)
		want = append(want, egress.ProbeResult{URL: u, Status: http.StatusFound, Location: resolved(t, u, probeRedirects[path])})
	}
	wantResults(t, f.probe(7, urls...), want...)
	wantSOCKS(t, fake, 3, probeThroughTor("probe"), probeThroughTor("probe"), probeThroughTor("probe"))
	if seen := site.paths(); len(seen) != 3 || slices.Contains(seen, "/x") {
		t.Fatalf("the site saw %v, want the three redirects alone", seen)
	}

	puny := "https://site.example/idn/puny"
	wantResults(t, f.probeRound(7, egress.ProbeEnd, puny),
		egress.ProbeResult{URL: puny, Status: http.StatusOK, Location: "https://xn--site-rwc.example/x"})
	hop := throughTor(s, socksName, "xn--site-rwc.example", 443)
	hop.password = "probe"
	wantSOCKS(t, fake, 5, probeThroughTor("probe"), probeThroughTor("probe"), probeThroughTor("probe"), probeThroughTor("probe"), hop)
}

// R8: a probe follows five redirects at most, so the request and five more.
func TestRunProbesStopsARedirectLoopAfterFiveHops(t *testing.T) {
	f, fake, site := newProbeFixture(t)
	got := f.probe(7, "https://site.example/loop")
	wantResults(t, got, egress.ProbeResult{URL: "https://site.example/loop", Status: http.StatusFound, Location: "https://site.example/loop"})
	want := make([]socksRequest, 6)
	for i := range want {
		want[i] = probeThroughTor("probe")
	}
	wantSOCKS(t, fake, 6, want...)
	if paths := site.paths(); len(paths) != 6 {
		t.Fatalf("the site saw %v, want six requests for /loop", paths)
	}
}

// R9: a round stops once the scope names another scan, so the probes of a
// scan that ended cannot hold the workers when the next scan's start probe
// comes, and their results are never written.
func TestRunProbesStopsARoundWhoseScanTheScopeNoLongerNames(t *testing.T) {
	f, _, site := newProbeFixture(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ended := make(chan error, 1)
	go func() {
		_, err := f.probeFile().Probe(ctx, 7, egress.ProbeStart, []string{
			"https://site.example/hold/1", "https://site.example/hold/2", "https://site.example/hold/3",
			"https://site.example/hold/4", "https://site.example/c",
		})
		ended <- err
	}()
	site.waitRequests(t, 4)
	f.scope(egress.Scope{ScanID: 8, Hosts: []string{"site.example"}, Ports: []int{80, 443}, Isolation: "0a7e5c94d1f3b268"})
	site.release()

	got := f.probe(8, "https://site.example/b")
	wantResults(t, got, egress.ProbeResult{URL: "https://site.example/b", Status: http.StatusOK})
	if paths := site.paths(); slices.Contains(paths, "/c") {
		t.Fatalf("the site saw %v, with scan 7's /c after the scope moved on", paths)
	}
	if _, err := os.Stat(filepath.Join(f.logDir, egress.ProbeResultName(7, egress.ProbeStart))); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("scan 7's result file: %v, want none", err)
	}
	cancel()
	if err := <-ended; !errors.Is(err, context.Canceled) {
		t.Fatalf("scan 7's Probe = %v, want it still waiting until cancelled", err)
	}
}

// R9: a probe reads no more than 256 KiB of a body, so a mark past that is
// never seen.
func TestRunProbesReadsAtMost256KiBOfABody(t *testing.T) {
	f, _, _ := newProbeFixture(t)
	got := f.probe(7, "https://site.example/big", "https://site.example/edge")
	wantResults(t, got,
		egress.ProbeResult{URL: "https://site.example/big", Status: http.StatusForbidden},
		egress.ProbeResult{URL: "https://site.example/edge", Blocked: true, Status: http.StatusForbidden, Reason: "403 with a PerimeterX captcha"},
	)
}

// panicOn is a log handler that panics on the record whose message is msg,
// which is how a test makes a probe's worker panic, and hands every other
// record to next.
type panicOn struct {
	msg  string
	next slog.Handler
}

func (panicOn) Enabled(context.Context, slog.Level) bool { return true }

func (h panicOn) Handle(ctx context.Context, r slog.Record) error {
	if r.Message == h.msg {
		panic("logging " + h.msg)
	}
	return h.next.Handle(ctx, r)
}

func (h panicOn) WithAttrs(attrs []slog.Attr) slog.Handler {
	return panicOn{msg: h.msg, next: h.next.WithAttrs(attrs)}
}

func (h panicOn) WithGroup(name string) slog.Handler {
	return panicOn{msg: h.msg, next: h.next.WithGroup(name)}
}

// R9: a probe that panics ends RunProbes with the panic, rather than leave a
// round that probes the site again at every poll.
func TestRunProbesEndsWhenAProbePanics(t *testing.T) {
	f, fake := newTorFixture(t)
	site := startProbeSite(t)
	fake.forwardTo(site.srv.Listener.Addr().String())
	f.scope(torScope)
	f.proxy.Logger = slog.New(panicOn{msg: "probe answered", next: f.proxy.Logger.Handler()})
	b, err := json.Marshal(egress.ProbeRequest{ScanID: 7, Round: egress.ProbeStart, URLs: []string{"https://site.example/b"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(filepath.Dir(f.scopePath), egress.ProbeFileName), b, 0o600); err != nil {
		t.Fatal(err)
	}

	done := make(chan error, 1)
	go func() { done <- f.proxy.RunProbes(t.Context(), 10*time.Millisecond) }()
	select {
	case err := <-done:
		if !errors.Is(err, safego.ErrPanic) {
			t.Fatalf("RunProbes = %v, want the panic", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("RunProbes went on after a probe panicked")
	}
}

// timedResolver fails every lookup, as a DNS blip does, and records when each
// came.
type timedResolver struct {
	mu sync.Mutex
	at []time.Time
}

func (r *timedResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.at = append(r.at, time.Now())
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

// R30: in direct mode the probe's retry waits 3 s after the attempt that got
// no answer, so a blip shorter than that fails one attempt, not both. The
// proxy here dials nothing and resolves in memory, so the probe runs inside
// the bubble on its fake clock.
func TestDirectProbeWaitsBeforeItsRetry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dir := t.TempDir()
		scopePath := filepath.Join(dir, "scope", "scope.json")
		logDir := filepath.Join(dir, "log")
		for _, d := range []string{filepath.Dir(scopePath), logDir} {
			if err := os.Mkdir(d, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		resolver := &timedResolver{}
		proxy := &egress.Proxy{
			ScopePath: scopePath, LogDir: logDir, Resolver: resolver,
			Dial: func(context.Context, string, string) (net.Conn, error) {
				return nil, errors.New("the test proxy dials nothing")
			},
			Logger: slog.New(slog.DiscardHandler),
		}
		if err := egress.WriteScope(scopePath, egress.Scope{ScanID: 7, Hosts: []string{"site.example"}, Ports: []int{443}}); err != nil {
			t.Fatal(err)
		}
		ctx, stop := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() { done <- proxy.RunProbes(ctx, 10*time.Millisecond) }()
		files := egress.ProbeFile{Dir: filepath.Dir(scopePath), LogDir: logDir, Poll: 10 * time.Millisecond}
		got, err := files.Probe(t.Context(), 7, egress.ProbeStart, []string{"https://site.example/"})
		stop()
		if err := <-done; err != nil {
			t.Fatalf("RunProbes = %v", err)
		}
		if err != nil {
			t.Fatalf("Probe: %v", err)
		}
		wantResults(t, got, egress.ProbeResult{URL: "https://site.example/", Blocked: true, Reason: egress.ReasonResolve})
		resolver.mu.Lock()
		defer resolver.mu.Unlock()
		if len(resolver.at) != 2 || resolver.at[1].Sub(resolver.at[0]) != 3*time.Second {
			t.Fatalf("lookups at %v, want two 3 s apart", resolver.at)
		}
	})
}

// Plan A R28: the direct egress probes too, through the dial that vets each
// host's addresses. A start URL that got no answer names what egress found
// of its host, so the server can say why the site did not answer: a name
// that does not resolve, an address that is not public, or a host no dial
// reached.
func TestRunProbesInDirectMode(t *testing.T) {
	site := startProbeSite(t)
	f := newFixture(t)
	f.dialTo(site.srv.Listener.Addr().String())
	f.answer("site.example", "93.184.216.34")
	f.answer("lan.example", "10.0.0.5")
	f.scope(egress.Scope{ScanID: 7, Hosts: []string{"site.example", "down.example", "lan.example"}, Ports: []int{80, 443}})
	runProbes(t, f)

	got := f.probe(7, "https://site.example/a", "https://down.example/", "https://lan.example/")
	wantResults(t, got,
		egress.ProbeResult{URL: "https://site.example/a", Blocked: true, Status: http.StatusForbidden, Reason: "cloudflare challenge"},
		egress.ProbeResult{URL: "https://down.example/", Blocked: true, Reason: egress.ReasonResolve},
		egress.ProbeResult{URL: "https://lan.example/", Blocked: true, Reason: egress.ReasonPrivate},
	)
	if _, dials, _ := f.recorded(); !reflect.DeepEqual(dials, []string{"93.184.216.34:443"}) {
		t.Fatalf("dials = %v, want the vetted address of site.example alone", dials)
	}

	// A host at a public address that no dial reaches is unreachable.
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	gone := closed.Addr().String()
	if err := closed.Close(); err != nil {
		t.Fatal(err)
	}
	g := newFixture(t)
	g.dialTo(gone)
	g.answer("gone.example", "93.184.216.35")
	g.scope(egress.Scope{ScanID: 8, Hosts: []string{"gone.example"}, Ports: []int{443}})
	runProbes(t, g)
	wantResults(t, g.probe(8, "https://gone.example/"),
		egress.ProbeResult{URL: "https://gone.example/", Blocked: true, Reason: egress.ReasonUnreachable})
}

// 0.3.1: an http:// start URL that gives no answer, as egress meets it twice.
// A scanner's plain HTTP request finds its connection closed without a byte,
// and the host goes into the scan's refusal log. The start probe dials the
// host itself, not through the proxy's handler, so it still names what egress
// found, and a direct scan none of whose start URLs answered fails with that
// reason rather than "no answer".
func TestRunProbesNamesWhyAPlainHTTPStartURLGotNoAnswer(t *testing.T) {
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	gone := closed.Addr().String()
	if err := closed.Close(); err != nil {
		t.Fatal(err)
	}
	f := newFixture(t)
	f.dialTo(gone)
	f.answer("gone.example", "93.184.216.35")
	f.answer("lan.example", "10.0.0.5")
	f.scope(egress.Scope{
		ScanID: 7, Hosts: []string{"gone.example", "lan.example"}, Ports: []int{80},
		Targets: []string{"gone.example:80", "lan.example:80"},
	})
	runProbes(t, f)

	f.getUnanswered("http://gone.example/x")
	f.getUnanswered("http://lan.example/x")
	wantRefusals(t, f.refusals(7),
		refused(7, "gone.example", 80, egress.ReasonUnreachable),
		refused(7, "lan.example", 80, egress.ReasonPrivate))
	wantResults(t, f.probe(7, "http://gone.example/", "http://lan.example/"),
		egress.ProbeResult{URL: "http://gone.example/", Blocked: true, Reason: egress.ReasonUnreachable},
		egress.ProbeResult{URL: "http://lan.example/", Blocked: true, Reason: egress.ReasonPrivate})
}
