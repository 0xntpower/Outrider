package main

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"outrider/internal/finding"
	"outrider/internal/platform/httpguard"
	"outrider/internal/platform/httpserve"
)

func env(vars map[string]string) func(string) string {
	return func(key string) string { return vars[key] }
}

func TestLoadConfigDefaults(t *testing.T) {
	cfg, err := loadConfig(env(nil))
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	if cfg.listen != ":8730" || cfg.logLevel != slog.LevelInfo || cfg.dbPath != "/data/outrider.db" {
		t.Fatalf("cfg = %+v, want :8730 at info with /data/outrider.db", cfg)
	}
	if hosts := cfg.hosts.String(); hosts != "" {
		t.Fatalf("hosts = %q, want none beyond loopback", hosts)
	}
}

func TestLoadConfigReadsTheEnvironment(t *testing.T) {
	cfg, err := loadConfig(env(map[string]string{
		"OUTRIDER_LISTEN":    "127.0.0.1:9000",
		"OUTRIDER_LOG_LEVEL": "debug",
		"OUTRIDER_DB":        "/elsewhere/o.db",
		"OUTRIDER_HOSTS":     "beast.tailf3a2aa.ts.net:8730",
	}))
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	if cfg.listen != "127.0.0.1:9000" || cfg.logLevel != slog.LevelDebug || cfg.dbPath != "/elsewhere/o.db" {
		t.Fatalf("cfg = %+v, want 127.0.0.1:9000 at debug with /elsewhere/o.db", cfg)
	}
	if hosts := cfg.hosts.String(); hosts != "beast.tailf3a2aa.ts.net:8730" {
		t.Fatalf("hosts = %q, want beast.tailf3a2aa.ts.net:8730", hosts)
	}
}

func TestRunServerExitsOneWhenTheDatabaseCannotOpen(t *testing.T) {
	// A port that was free a moment ago: a server that skipped the database
	// would serve on it until ctx ends and then exit 0.
	ln := listen(t)
	addr := ln.Addr().String()
	ln.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	code := runServer(ctx, env(map[string]string{
		"OUTRIDER_LISTEN": addr,
		// Its directory does not exist, so the file cannot be created.
		"OUTRIDER_DB": filepath.Join(t.TempDir(), "missing", "outrider.db"),
	}))
	if code != 1 {
		t.Fatalf("exit = %d with a database that cannot open, want 1", code)
	}
}

func TestLoadConfigNamesEveryBadField(t *testing.T) {
	_, err := loadConfig(env(map[string]string{
		"OUTRIDER_LISTEN":    "nowhere",
		"OUTRIDER_LOG_LEVEL": "loud",
		"OUTRIDER_HOSTS":     "https://beast.tailf3a2aa.ts.net:8730",
	}))
	if err == nil {
		t.Fatal("loadConfig accepted a bad listen address, log level and host list")
	}
	for _, field := range []string{"OUTRIDER_LISTEN", "OUTRIDER_LOG_LEVEL", "OUTRIDER_HOSTS"} {
		if !strings.Contains(err.Error(), field) {
			t.Fatalf("error %q does not name %s", err, field)
		}
	}
}

// testServer is the server with its stores on a fresh database, closed when
// the test ends.
func testServer(t *testing.T, logger *slog.Logger) *http.Server {
	t.Helper()
	database, err := openDB(t.Context(), filepath.Join(t.TempDir(), "outrider.db"))
	if err != nil {
		t.Fatalf("openDB: %v", err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close the database: %v", err)
		}
	})
	return newServer(logger, httpguard.Hosts{}, newSites(database), finding.NewStore(database))
}

func listen(t *testing.T) net.Listener {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	return ln
}

func TestServeAnswersThenStopsWhenCancelled(t *testing.T) {
	logger := slog.New(slog.DiscardHandler)
	srv := testServer(t, logger)
	ln := listen(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	exit := make(chan int, 1)
	go func() {
		exit <- httpserve.Serve(ctx, logger, srv, ln, shutdownTimeout)
	}()

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+ln.Addr().String()+"/healthz", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /healthz: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /healthz = %d, want 200", resp.StatusCode)
	}

	cancel()
	select {
	case code := <-exit:
		if code != 0 {
			t.Fatalf("serve exit = %d after a clean shutdown, want 0", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("serve did not return after its context was cancelled")
	}
}

func TestServerGuardsEveryRoute(t *testing.T) {
	handler := testServer(t, slog.New(slog.DiscardHandler)).Handler
	cases := []struct {
		method, path, host, fetchSite string
		want                          int
	}{
		{http.MethodGet, "/healthz", "127.0.0.1:8730", "", http.StatusOK},
		{http.MethodGet, "/healthz", "evil.example:8730", "", http.StatusForbidden},
		{http.MethodGet, "/", "evil.example:8730", "", http.StatusForbidden},
		{http.MethodGet, "/api/v1/sites", "127.0.0.1:8730", "", http.StatusOK},
		{http.MethodGet, "/api/v1/sites", "evil.example:8730", "", http.StatusForbidden},
		// The site routes are mounted, and the guard stands in front of them.
		{http.MethodPost, "/api/v1/sites", "127.0.0.1:8730", "", http.StatusBadRequest},
		{http.MethodPost, "/api/v1/sites", "127.0.0.1:8730", "cross-site", http.StatusForbidden},
		// So are the dismissal routes. Unmounted, both paths would reach the UI.
		{http.MethodPost, "/api/v1/sites/1/dismissals", "127.0.0.1:8730", "", http.StatusBadRequest},
		{http.MethodDelete, "/api/v1/sites/1/dismissals/" + strings.Repeat("0", 64), "127.0.0.1:8730", "", http.StatusNotFound},
		{http.MethodPost, "/api/v1/sites/1/dismissals", "127.0.0.1:8730", "cross-site", http.StatusForbidden},
		// A cross-site write is refused on every route, whatever the path
		// cleans to.
		{http.MethodPost, "/", "127.0.0.1:8730", "cross-site", http.StatusForbidden},
		{http.MethodPost, "/api/..%2fx", "127.0.0.1:8730", "cross-site", http.StatusForbidden},
	}
	for _, tc := range cases {
		req := httptest.NewRequest(tc.method, tc.path, strings.NewReader("{}"))
		req.Host = tc.host
		req.Header.Set("Content-Type", "application/json")
		if tc.fetchSite != "" {
			req.Header.Set("Sec-Fetch-Site", tc.fetchSite)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != tc.want {
			t.Errorf("%s %s with Host %s = %d, want %d", tc.method, tc.path, tc.host, rec.Code, tc.want)
		}
	}
}
