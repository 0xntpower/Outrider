package egress_test

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"outrider/internal/egress"
)

// probeSite is a TLS site: /a answers the recorded Cloudflare challenge,
// /redirect a 302 to /login, and every other path a plain page. It records
// every request.
type probeSite struct {
	srv *httptest.Server

	mu   sync.Mutex
	seen []seenRequest
}

func startProbeSite(t *testing.T) *probeSite {
	t.Helper()
	status, header, body := blockFixture(t, "cloudflare-challenge")
	s := &probeSite{}
	s.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.seen = append(s.seen, seenRequest{host: r.Host, path: r.URL.Path, uri: r.RequestURI, header: r.Header.Clone()})
		s.mu.Unlock()
		switch r.URL.Path {
		case "/a":
			maps.Copy(w.Header(), header)
			w.WriteHeader(status)
			w.Write(body)
		case "/redirect":
			http.Redirect(w, r, "/login", http.StatusFound)
		default:
			io.WriteString(w, "hello")
		}
	}))
	t.Cleanup(s.srv.Close)
	return s
}

func (s *probeSite) requests() []seenRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slicesClone(s.seen)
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
	ctx, cancel := context.WithTimeout(f.t.Context(), 20*time.Second)
	defer cancel()
	results, err := f.probeFile().Probe(ctx, scanID, egress.ProbeStart, urls)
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

func TestRunProbesSkipsAURLTheScopeDoesNotAdmit(t *testing.T) {
	f, fake, site := newProbeFixture(t)
	got := f.probe(7,
		"https://elsewhere.example/",
		"https://site.example:8443/",
		"ftp://site.example/",
		"://site.example/",
		"https://site.example/b",
	)
	wantResults(t, got, egress.ProbeResult{URL: "https://site.example/b", Status: http.StatusOK})
	wantSOCKS(t, fake, 1, probeThroughTor("probe"))
	if seen := site.requests(); len(seen) != 1 || seen[0].path != "/b" {
		t.Fatalf("the site saw %+v, want one request for /b", seen)
	}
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

func TestRunProbesFollowsNoRedirect(t *testing.T) {
	f, _, site := newProbeFixture(t)
	got := f.probe(7, "https://site.example/redirect")
	wantResults(t, got, egress.ProbeResult{URL: "https://site.example/redirect", Status: http.StatusFound})
	if seen := site.requests(); len(seen) != 1 || seen[0].path != "/redirect" {
		t.Fatalf("the site saw %+v, want one request for /redirect", seen)
	}
}

// Plan A R28: the direct egress probes too, through the dial that vets each
// host's addresses.
func TestRunProbesInDirectMode(t *testing.T) {
	site := startProbeSite(t)
	f := newFixture(t)
	f.dialTo(site.srv.Listener.Addr().String())
	f.answer("site.example", "93.184.216.34")
	f.scope(egress.Scope{ScanID: 7, Hosts: []string{"site.example", "down.example"}, Ports: []int{80, 443}})
	runProbes(t, f)

	got := f.probe(7, "https://site.example/a", "https://down.example/")
	wantResults(t, got,
		egress.ProbeResult{URL: "https://site.example/a", Blocked: true, Status: http.StatusForbidden, Reason: "cloudflare challenge"},
		egress.ProbeResult{URL: "https://down.example/", Blocked: true, Reason: "no answer"},
	)
	if _, dials, _ := f.recorded(); !reflect.DeepEqual(dials, []string{"93.184.216.34:443"}) {
		t.Fatalf("dials = %v, want the vetted address of site.example alone", dials)
	}
}
