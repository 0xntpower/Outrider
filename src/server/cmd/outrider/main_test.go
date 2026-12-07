package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"outrider/internal/egress"
	"outrider/internal/platform/buildinfo"
	"outrider/internal/platform/db"
	"outrider/internal/platform/httpserve"
	"outrider/internal/platform/torcontrol"
	"outrider/internal/scan"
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
	if cfg.jobsDir != "/jobs" || cfg.scopeFile != "/scope/scope.json" || cfg.egressLogDir != "/egress-log" ||
		cfg.egressProxy != "http://outrider-egress:3128" {
		t.Fatalf("cfg = %+v, want /jobs, /scope/scope.json, /egress-log and http://outrider-egress:3128", cfg)
	}
	if cfg.torScopeFile != "/scope-tor/scope.json" || cfg.egressTorLogDir != "/egress-tor-log" ||
		cfg.egressTorProxy != "http://outrider-egress-tor:3128" {
		t.Fatalf("cfg = %+v, want /scope-tor/scope.json, /egress-tor-log and http://outrider-egress-tor:3128", cfg)
	}
	if cfg.torControlSocket != "/run/tor-control/control.sock" || cfg.torControlCookie != "/run/tor-control/control.authcookie" {
		t.Fatalf("cfg = %+v, want Tor's control socket and cookie on /run/tor-control", cfg)
	}
}

func TestLoadConfigReadsTheEnvironment(t *testing.T) {
	cfg, err := loadConfig(env(map[string]string{
		"OUTRIDER_LISTEN":         "127.0.0.1:9000",
		"OUTRIDER_LOG_LEVEL":      "debug",
		"OUTRIDER_DB":             "/elsewhere/o.db",
		"OUTRIDER_HOSTS":          "outrider.example.ts.net:8730",
		"OUTRIDER_JOBS_DIR":       "/srv/jobs",
		"OUTRIDER_SCOPE_FILE":     "/srv/scope/current.json",
		"OUTRIDER_EGRESS_LOG_DIR": "/srv/refused",
		"OUTRIDER_EGRESS_PROXY":   "http://10.0.0.5:8080",

		"OUTRIDER_TOR_SCOPE_FILE":     "/srv/scope-tor/current.json",
		"OUTRIDER_EGRESS_TOR_LOG_DIR": "/srv/refused-tor",
		"OUTRIDER_EGRESS_TOR_PROXY":   "http://10.0.0.6:8080",
		"OUTRIDER_TOR_CONTROL_SOCKET": "/srv/tor/control",
		"OUTRIDER_TOR_CONTROL_COOKIE": "/srv/tor/cookie",
	}))
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	if cfg.listen != "127.0.0.1:9000" || cfg.logLevel != slog.LevelDebug || cfg.dbPath != "/elsewhere/o.db" {
		t.Fatalf("cfg = %+v, want 127.0.0.1:9000 at debug with /elsewhere/o.db", cfg)
	}
	if hosts := cfg.hosts.String(); hosts != "outrider.example.ts.net:8730" {
		t.Fatalf("hosts = %q, want outrider.example.ts.net:8730", hosts)
	}
	if cfg.jobsDir != "/srv/jobs" || cfg.scopeFile != "/srv/scope/current.json" || cfg.egressLogDir != "/srv/refused" ||
		cfg.egressProxy != "http://10.0.0.5:8080" {
		t.Fatalf("cfg = %+v, want the jobs, scope, egress log and proxy settings", cfg)
	}
	if cfg.torScopeFile != "/srv/scope-tor/current.json" || cfg.egressTorLogDir != "/srv/refused-tor" ||
		cfg.egressTorProxy != "http://10.0.0.6:8080" {
		t.Fatalf("cfg = %+v, want the Tor scope, egress log and proxy settings", cfg)
	}
	if cfg.torControlSocket != "/srv/tor/control" || cfg.torControlCookie != "/srv/tor/cookie" {
		t.Fatalf("cfg = %+v, want the Tor control socket and cookie settings", cfg)
	}
}

// The two routes share no scope directory, log directory or proxy, so
// neither egress can be handed the other route's scope, refusals or requests.
// Two spellings of one proxy are one proxy.
func TestLoadConfigRefusesRoutesThatShare(t *testing.T) {
	cases := []struct {
		name string
		vars map[string]string
		want []string
	}{
		{"one scope directory", map[string]string{
			"OUTRIDER_SCOPE_FILE": "/scope/scope.json", "OUTRIDER_TOR_SCOPE_FILE": "/scope/tor.json",
		}, []string{"OUTRIDER_SCOPE_FILE", "OUTRIDER_TOR_SCOPE_FILE", "/scope"}},
		{"one scope file", map[string]string{"OUTRIDER_TOR_SCOPE_FILE": "/scope//scope.json"},
			[]string{"OUTRIDER_SCOPE_FILE", "OUTRIDER_TOR_SCOPE_FILE"}},
		{"one log directory", map[string]string{"OUTRIDER_EGRESS_TOR_LOG_DIR": "/egress-log/"},
			[]string{"OUTRIDER_EGRESS_LOG_DIR", "OUTRIDER_EGRESS_TOR_LOG_DIR", "/egress-log"}},
		{"one proxy", map[string]string{"OUTRIDER_EGRESS_TOR_PROXY": "http://Outrider-Egress:3128/"},
			[]string{"OUTRIDER_EGRESS_PROXY", "OUTRIDER_EGRESS_TOR_PROXY", "outrider-egress:3128"}},
	}
	for _, c := range cases {
		_, err := loadConfig(env(c.vars))
		for _, want := range c.want {
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("%s: loadConfig = %v, want an error naming %s", c.name, err, want)
			}
		}
	}
}

// Each lane pairs a route's scope file, refusal log and probes with that
// route's proxy. A Tor scope with the direct proxy would send a Tor scan's
// jobs to the direct egress, and a Tor probe written beside the direct scope
// would leave from the host's own address.
func TestLanesPairEachScopeWithItsProxy(t *testing.T) {
	cfg, err := loadConfig(env(nil))
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	got := lanes(cfg)
	want := map[scan.Route]struct {
		scope egress.ScopeFile
		probe egress.ProbeFile
		proxy string
	}{
		scan.RouteDirect: {
			egress.ScopeFile{Path: "/scope/scope.json", LogDir: "/egress-log"},
			egress.ProbeFile{Dir: "/scope", LogDir: "/egress-log", Poll: time.Second},
			"http://outrider-egress:3128",
		},
		scan.RouteTor: {
			egress.ScopeFile{Path: "/scope-tor/scope.json", LogDir: "/egress-tor-log"},
			egress.ProbeFile{Dir: "/scope-tor", LogDir: "/egress-tor-log", Poll: time.Second},
			"http://outrider-egress-tor:3128",
		},
	}
	if len(got) != len(want) {
		t.Fatalf("lanes = %+v, want one for each of %d routes", got, len(want))
	}
	for route, w := range want {
		lane, ok := got[route]
		if !ok {
			t.Fatalf("no lane for %v", route)
		}
		scope, scopeOK := lane.Scope.(egress.ScopeFile)
		probe, probeOK := lane.Probe.(egress.ProbeFile)
		if !scopeOK || !probeOK || scope != w.scope || probe != w.probe || lane.Proxy != w.proxy {
			t.Errorf("the %v lane = %+v, want %+v and %+v through %s", route, lane, w.scope, w.probe, w.proxy)
		}
	}
}

// The scan service asks Tor through its control socket with the cookie,
// and each call ends within 5 s.
func TestTorClientUsesTheControlSettings(t *testing.T) {
	cfg, err := loadConfig(env(map[string]string{
		"OUTRIDER_TOR_CONTROL_SOCKET": "/srv/tor/control", "OUTRIDER_TOR_CONTROL_COOKIE": "/srv/tor/cookie",
	}))
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	want := torcontrol.Client{Socket: "/srv/tor/control", Cookie: "/srv/tor/cookie", Timeout: 5 * time.Second}
	if got := torClient(cfg); got != want {
		t.Fatalf("torClient = %+v, want %+v", got, want)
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

// freeAddr is a loopback address whose port was free a moment ago.
func freeAddr(t *testing.T) string {
	t.Helper()
	ln := listen(t)
	addr := ln.Addr().String()
	ln.Close()
	return addr
}

func TestRunServerExitsOneWhenRecoverFails(t *testing.T) {
	for _, setting := range []string{"OUTRIDER_SCOPE_FILE", "OUTRIDER_TOR_SCOPE_FILE"} {
		t.Run(setting, func(t *testing.T) {
			vars := scanEnv(t)
			// The scope file is a directory with a file in it, which Recover
			// cannot remove when it clears the scope. A server that skipped
			// Recover would serve until ctx ends and then exit 0.
			if err := os.MkdirAll(filepath.Join(vars[setting], "planted"), 0o700); err != nil {
				t.Fatalf("plant a directory at the scope file: %v", err)
			}
			vars["OUTRIDER_LISTEN"] = freeAddr(t)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			if code := runServer(ctx, env(vars)); code != 1 {
				t.Fatalf("exit = %d when Recover fails, want 1", code)
			}
		})
	}
}

func TestRunServerExitsOneWhenAScanDirectoryIsMissing(t *testing.T) {
	cases := []struct {
		name, setting string
		// spoil breaks one directory of the environment vars.
		spoil func(t *testing.T, vars map[string]string) (path string)
	}{
		{"a job directory missing", "OUTRIDER_JOBS_DIR", func(t *testing.T, vars map[string]string) string {
			return remove(t, filepath.Join(vars["OUTRIDER_JOBS_DIR"], "testssl"))
		}},
		{"the scope file's directory missing", "OUTRIDER_SCOPE_FILE", func(t *testing.T, vars map[string]string) string {
			return remove(t, filepath.Dir(vars["OUTRIDER_SCOPE_FILE"]))
		}},
		{"the egress log directory missing", "OUTRIDER_EGRESS_LOG_DIR", func(t *testing.T, vars map[string]string) string {
			return remove(t, vars["OUTRIDER_EGRESS_LOG_DIR"])
		}},
		{"the Tor scope file's directory missing", "OUTRIDER_TOR_SCOPE_FILE", func(t *testing.T, vars map[string]string) string {
			return remove(t, filepath.Dir(vars["OUTRIDER_TOR_SCOPE_FILE"]))
		}},
		{"the Tor egress log directory missing", "OUTRIDER_EGRESS_TOR_LOG_DIR", func(t *testing.T, vars map[string]string) string {
			return remove(t, vars["OUTRIDER_EGRESS_TOR_LOG_DIR"])
		}},
		{"the Tor control socket's directory missing", "OUTRIDER_TOR_CONTROL_SOCKET", func(t *testing.T, vars map[string]string) string {
			return remove(t, filepath.Dir(vars["OUTRIDER_TOR_CONTROL_SOCKET"]))
		}},
		{"the egress log directory a file", "OUTRIDER_EGRESS_LOG_DIR", func(t *testing.T, vars map[string]string) string {
			path := remove(t, vars["OUTRIDER_EGRESS_LOG_DIR"])
			if err := os.WriteFile(path, nil, 0o600); err != nil {
				t.Fatalf("write %s: %v", path, err)
			}
			return path
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			vars := scanEnv(t)
			path := tc.spoil(t, vars)
			vars["OUTRIDER_LISTEN"] = freeAddr(t)
			cfg, err := loadConfig(env(vars))
			if err != nil {
				t.Fatalf("loadConfig: %v", err)
			}
			if err := checkDirs(cfg); err == nil || !strings.Contains(err.Error(), tc.setting) ||
				!strings.Contains(err.Error(), path) {
				t.Fatalf("checkDirs = %v, want an error naming %s and %s", err, tc.setting, path)
			}
			// A server that skipped the check would serve until ctx ends and
			// then exit 0.
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			if code := runServer(ctx, env(vars)); code != 1 {
				t.Fatalf("exit = %d, want 1", code)
			}
		})
	}
}

// remove removes the directory at path and returns path.
func remove(t *testing.T, path string) string {
	t.Helper()
	if err := os.Remove(path); err != nil {
		t.Fatalf("remove %s: %v", path, err)
	}
	return path
}

// waitFor polls cond until it holds, and fails the test after 10 s.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); !cond(); {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// call sends method url with body as JSON and returns the status and body.
// It reports status 0 when the request fails.
func call(t *testing.T, method, url, body string) (int, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, url, strings.NewReader(body))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, ""
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("%s %s: read the body: %v", method, url, err)
	}
	return resp.StatusCode, string(b)
}

func TestRunServerRunsScansAndStopsItsWorker(t *testing.T) {
	vars := scanEnv(t)
	addr := freeAddr(t)
	vars["OUTRIDER_LISTEN"] = addr
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	exit := make(chan int, 1)
	go func() {
		exit <- runServer(ctx, env(vars))
	}()

	base := "http://" + addr
	waitFor(t, "the server to answer", func() bool {
		code, _ := call(t, http.MethodGet, base+"/healthz", "")
		return code == http.StatusOK
	})
	code, body := call(t, http.MethodPost, base+"/api/v1/sites", `{"name":"Shop","urls":["https://shop.example/"]}`)
	var created struct {
		ID int64 `json:"id"`
	}
	if code != http.StatusCreated || json.Unmarshal([]byte(body), &created) != nil {
		t.Fatalf("POST /api/v1/sites = %d %s, want 201 with the site", code, body)
	}
	scansURL := base + "/api/v1/sites/" + strconv.FormatInt(created.ID, 10) + "/scans"
	code, body = call(t, http.MethodPost, scansURL, `{"level":"safe"}`)
	var started struct {
		ID int64 `json:"id"`
	}
	if code != http.StatusCreated || json.Unmarshal([]byte(body), &started) != nil {
		t.Fatalf("POST %s = %d %s, want 201 with the scan", scansURL, code, body)
	}
	// The export is mounted, and names the version the binary carries.
	exportURL := base + "/api/v1/scans/" + strconv.FormatInt(started.ID, 10) + "/export"
	code, body = call(t, http.MethodGet, exportURL, "")
	if code != http.StatusOK || !strings.Contains(body, "by Outrider "+buildinfo.Version) {
		t.Fatalf("GET %s = %d %.200s, want 200 with the report naming Outrider %s", exportURL, code, body, buildinfo.Version)
	}
	// The status names the same version, and Tor, whose control socket is
	// not there, is not ready.
	code, body = call(t, http.MethodGet, base+"/api/v1/status", "")
	if want := `{"version":"` + buildinfo.Version + `","tor_ready":false}`; code != http.StatusOK || strings.TrimSpace(body) != want {
		t.Fatalf("GET /api/v1/status = %d %s, want 200 with %s", code, body, want)
	}

	// The worker runs: it publishes the scope, probes the start URL through
	// the direct egress, which this test plays by answering the probe request
	// the worker wrote beside the scope, and hands each scanner its job.
	waitFor(t, "the start probe's request", func() bool {
		_, err := os.Stat(filepath.Join(filepath.Dir(vars["OUTRIDER_SCOPE_FILE"]), egress.ProbeFileName))
		return err == nil
	})
	answer := filepath.Join(vars["OUTRIDER_EGRESS_LOG_DIR"], egress.ProbeResultName(started.ID, egress.ProbeStart))
	if err := os.WriteFile(answer, []byte(`[{"url":"https://shop.example/","status":200}]`), 0o600); err != nil {
		t.Fatalf("answer the start probe: %v", err)
	}
	jobs := vars["OUTRIDER_JOBS_DIR"]
	for _, name := range []string{"feroxbuster", "nuclei", "testssl", "zap"} {
		waitFor(t, name+"'s job", func() bool {
			_, err := os.Stat(filepath.Join(jobs, name, "job.json"))
			return err == nil
		})
	}
	if _, err := os.Stat(vars["OUTRIDER_SCOPE_FILE"]); err != nil {
		t.Fatalf("the scope was not published: %v", err)
	}
	if _, err := os.Stat(vars["OUTRIDER_TOR_SCOPE_FILE"]); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a direct scan left a Tor scope (%v), want none", err)
	}

	cancel()
	select {
	case code := <-exit:
		if code != 0 {
			t.Fatalf("exit = %d after a clean stop, want 0", code)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the server did not stop after its context was cancelled")
	}
	// runServer waited for the worker, which cleared the scan's jobs and the
	// scope on its way out.
	for _, name := range []string{"feroxbuster", "nuclei", "testssl", "zap"} {
		entries, err := os.ReadDir(filepath.Join(jobs, name))
		if err != nil || len(entries) != 0 {
			t.Errorf("%s's job directory holds %v (%v), want it cleared", name, entries, err)
		}
	}
	if _, err := os.Stat(vars["OUTRIDER_SCOPE_FILE"]); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the scope file is still there (%v), want it cleared", err)
	}
}

func TestLoadConfigTestRate(t *testing.T) {
	cfg, err := loadConfig(env(map[string]string{"OUTRIDER_TEST_REQUESTS_PER_SECOND": "500"}))
	if err != nil || cfg.testRate != 500 {
		t.Fatalf("loadConfig = %d, %v, want a test rate of 500", cfg.testRate, err)
	}
	if cfg, err := loadConfig(env(nil)); err != nil || cfg.testRate != 0 {
		t.Fatalf("loadConfig without the variable = %d, %v, want no test rate", cfg.testRate, err)
	}
	for _, bad := range []string{"0", "1001", "fast", "-5"} {
		_, err := loadConfig(env(map[string]string{"OUTRIDER_TEST_REQUESTS_PER_SECOND": bad}))
		if err == nil || !strings.Contains(err.Error(), "OUTRIDER_TEST_REQUESTS_PER_SECOND") {
			t.Errorf("loadConfig(%q) = %v, want an error naming the variable", bad, err)
		}
	}
}

func TestLoadConfigNamesEveryBadField(t *testing.T) {
	_, err := loadConfig(env(map[string]string{
		"OUTRIDER_LISTEN":           "nowhere",
		"OUTRIDER_LOG_LEVEL":        "loud",
		"OUTRIDER_HOSTS":            "https://outrider.example.ts.net:8730",
		"OUTRIDER_EGRESS_PROXY":     "outrider-egress:3128",
		"OUTRIDER_EGRESS_TOR_PROXY": "socks5://outrider-egress-tor:3128",
	}))
	if err == nil {
		t.Fatal("loadConfig accepted a bad listen address, log level, host list and proxies")
	}
	for _, field := range []string{
		"OUTRIDER_LISTEN", "OUTRIDER_LOG_LEVEL", "OUTRIDER_HOSTS", "OUTRIDER_EGRESS_PROXY", "OUTRIDER_EGRESS_TOR_PROXY",
	} {
		if !strings.Contains(err.Error(), field) {
			t.Fatalf("error %q does not name %s", err, field)
		}
	}
}

// scanEnv is the environment of a server whose job, scope and egress log
// directories are fresh ones, with a job directory for every bundled
// scanner, and whose database is a fresh file.
func scanEnv(t *testing.T) map[string]string {
	t.Helper()
	dir := t.TempDir()
	jobs := filepath.Join(dir, "jobs")
	for _, d := range []string{
		"jobs/feroxbuster", "jobs/nuclei", "jobs/testssl", "jobs/zap", "scope", "egress-log", "scope-tor", "egress-tor-log",
		"tor-control",
	} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o700); err != nil {
			t.Fatalf("make %s: %v", d, err)
		}
	}
	return map[string]string{
		"OUTRIDER_DB":             filepath.Join(dir, "outrider.db"),
		"OUTRIDER_JOBS_DIR":       jobs,
		"OUTRIDER_SCOPE_FILE":     filepath.Join(dir, "scope", "scope.json"),
		"OUTRIDER_EGRESS_LOG_DIR": filepath.Join(dir, "egress-log"),
		"OUTRIDER_LOG_LEVEL":      "error",

		"OUTRIDER_TOR_SCOPE_FILE":     filepath.Join(dir, "scope-tor", "scope.json"),
		"OUTRIDER_EGRESS_TOR_LOG_DIR": filepath.Join(dir, "egress-tor-log"),
		"OUTRIDER_TOR_CONTROL_SOCKET": filepath.Join(dir, "tor-control", "control.sock"),
		"OUTRIDER_TOR_CONTROL_COOKIE": filepath.Join(dir, "tor-control", "control.authcookie"),
	}
}

// testServer is the server with its stores and scan service on a fresh
// database and fresh directories, closed when the test ends. Its worker does
// not run.
func testServer(t *testing.T, logger *slog.Logger) *http.Server {
	t.Helper()
	return testServerWith(t, logger, scanEnv(t))
}

// testServerWith is testServer on the environment vars, which scanEnv makes.
func testServerWith(t *testing.T, logger *slog.Logger, vars map[string]string) *http.Server {
	t.Helper()
	cfg, err := loadConfig(env(vars))
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	database, err := openDB(t.Context(), cfg.dbPath)
	if err != nil {
		t.Fatalf("openDB: %v", err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close the database: %v", err)
		}
	})
	key, err := db.Key(t.Context(), database, mcpConfirmKey)
	if err != nil {
		t.Fatalf("read the MCP confirmation key: %v", err)
	}
	srv, _, err := newServer(logger, cfg, database, key)
	if err != nil {
		t.Fatalf("newServer: %v", err)
	}
	return srv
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
	// contentType is application/json when the row leaves it empty.
	cases := []struct {
		method, path, host, fetchSite, contentType string
		want                                       int
	}{
		{http.MethodGet, "/healthz", "127.0.0.1:8730", "", "", http.StatusOK},
		{http.MethodGet, "/healthz", "evil.example:8730", "", "", http.StatusForbidden},
		{http.MethodGet, "/", "evil.example:8730", "", "", http.StatusForbidden},
		{http.MethodGet, "/api/v1/sites", "127.0.0.1:8730", "", "", http.StatusOK},
		{http.MethodGet, "/api/v1/sites", "evil.example:8730", "", "", http.StatusForbidden},
		// The site routes are mounted, and the guard stands in front of them.
		{http.MethodPost, "/api/v1/sites", "127.0.0.1:8730", "", "", http.StatusBadRequest},
		{http.MethodPost, "/api/v1/sites", "127.0.0.1:8730", "cross-site", "", http.StatusForbidden},
		// So are the dismissal routes. Unmounted, both paths would reach the UI.
		{http.MethodPost, "/api/v1/sites/1/dismissals", "127.0.0.1:8730", "", "", http.StatusBadRequest},
		{http.MethodDelete, "/api/v1/sites/1/dismissals/" + strings.Repeat("0", 64), "127.0.0.1:8730", "", "", http.StatusNotFound},
		{http.MethodPost, "/api/v1/sites/1/dismissals", "127.0.0.1:8730", "cross-site", "", http.StatusForbidden},
		// And the scan routes. Site 1 and scan 1 do not exist, and an empty
		// start request has no level.
		{http.MethodPost, "/api/v1/sites/1/scans", "127.0.0.1:8730", "", "", http.StatusBadRequest},
		{http.MethodPost, "/api/v1/sites/1/scans", "127.0.0.1:8730", "cross-site", "", http.StatusForbidden},
		{http.MethodGet, "/api/v1/sites/1/scans", "127.0.0.1:8730", "", "", http.StatusNotFound},
		{http.MethodGet, "/api/v1/sites/1/scans", "evil.example:8730", "", "", http.StatusForbidden},
		{http.MethodGet, "/api/v1/scans/1", "127.0.0.1:8730", "", "", http.StatusNotFound},
		{http.MethodGet, "/api/v1/scans/1/findings", "127.0.0.1:8730", "", "", http.StatusNotFound},
		{http.MethodGet, "/api/v1/scans/1/export", "127.0.0.1:8730", "", "", http.StatusNotFound},
		{http.MethodGet, "/api/v1/scans/1/export", "evil.example:8730", "", "", http.StatusForbidden},
		{http.MethodPost, "/api/v1/scans/1/cancel", "127.0.0.1:8730", "", "", http.StatusNotFound},
		{http.MethodPost, "/api/v1/scans/1/cancel", "127.0.0.1:8730", "cross-site", "", http.StatusForbidden},
		{http.MethodDelete, "/api/v1/scans/1", "127.0.0.1:8730", "", "", http.StatusNotFound},
		{http.MethodDelete, "/api/v1/scans/1", "127.0.0.1:8730", "cross-site", "", http.StatusForbidden},
		// And the status route, which answers whether or not Tor does.
		{http.MethodGet, "/api/v1/status", "127.0.0.1:8730", "", "", http.StatusOK},
		{http.MethodGet, "/api/v1/status", "evil.example:8730", "", "", http.StatusForbidden},
		// A cross-site write is refused on every route, whatever the path
		// cleans to.
		{http.MethodPost, "/", "127.0.0.1:8730", "cross-site", "", http.StatusForbidden},
		{http.MethodPost, "/api/..%2fx", "127.0.0.1:8730", "cross-site", "", http.StatusForbidden},
		// The MCP server stands behind the same guard, so a page the owner
		// has open cannot post to it from elsewhere, cross-site, or as a
		// simple request that skips the preflight.
		{http.MethodPost, "/mcp", "evil.example:8730", "", "", http.StatusForbidden},
		{http.MethodPost, "/mcp", "127.0.0.1:8730", "cross-site", "", http.StatusForbidden},
		{http.MethodPost, "/mcp", "127.0.0.1:8730", "", "text/plain", http.StatusUnsupportedMediaType},
		// It takes POST alone, and a GET gets its 405, never the UI's page.
		{http.MethodGet, "/mcp", "127.0.0.1:8730", "", "", http.StatusMethodNotAllowed},
	}
	for _, tc := range cases {
		req := httptest.NewRequest(tc.method, tc.path, strings.NewReader("{}"))
		req.Host = tc.host
		req.Header.Set("Content-Type", cmp.Or(tc.contentType, "application/json"))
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

func TestMCPAnswersAHostTheGuardAdmits(t *testing.T) {
	vars := scanEnv(t)
	vars["OUTRIDER_HOSTS"] = "outrider.example:8730"
	// A real listener on loopback, which Tailscale Serve or a reverse proxy
	// reaches with a name OUTRIDER_HOSTS lists as the Host.
	srv := httptest.NewServer(testServerWith(t, slog.New(slog.DiscardHandler), vars).Handler)
	t.Cleanup(srv.Close)
	initialize := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":` +
		`{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"outrider-test","version":"1.0.0"}}}`
	for host, want := range map[string]int{"outrider.example:8730": http.StatusOK, "evil.example:8730": http.StatusForbidden} {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL+"/mcp", strings.NewReader(initialize))
		if err != nil {
			t.Fatalf("new request: %v", err)
		}
		req.Host = host
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatalf("POST /mcp with Host %s: %v", host, err)
		}
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("POST /mcp with Host %s = %d, want %d", host, resp.StatusCode, want)
		}
	}
}

// mcpSession connects an MCP client to /mcp on handler, served on loopback,
// as an agent's client connects.
func mcpSession(t *testing.T, handler http.Handler) *mcp.ClientSession {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	client := mcp.NewClient(&mcp.Implementation{Name: "outrider-test", Version: "1.0.0"}, nil)
	transport := &mcp.StreamableClientTransport{Endpoint: srv.URL + "/mcp", DisableStandaloneSSE: true, MaxRetries: -1}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	session, err := client.Connect(ctx, transport, nil)
	if err != nil {
		t.Fatalf("connect to /mcp: %v", err)
	}
	t.Cleanup(func() {
		// A stateless server holds no session, so the close says nothing
		// about it.
		_ = session.Close()
	})
	return session
}

// callTool calls the tool name with args, none when nil, and answers the one
// text block of its result. A refusal fails the test.
func callTool(t *testing.T, session *mcp.ClientSession, name string, args any) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	if len(res.Content) != 1 {
		t.Fatalf("%s answered %d content blocks, want 1", name, len(res.Content))
	}
	text, ok := res.Content[0].(*mcp.TextContent)
	if !ok {
		t.Fatalf("%s answered %T, want text", name, res.Content[0])
	}
	if res.IsError {
		t.Fatalf("%s refused: %s", name, text.Text)
	}
	return text.Text
}

// status_view reads GET /api/v1/status through the server's own mux, so an
// agent gets the version and Tor's readiness as the dashboard does.
func TestStatusViewReadsTheStatusRoute(t *testing.T) {
	session := mcpSession(t, testServer(t, slog.New(slog.DiscardHandler)).Handler)
	// Tor's control socket is not there, so Tor is not ready.
	want := `{"version":"` + buildinfo.Version + `","tor_ready":false}`
	if got := callTool(t, session, "status_view", nil); got != want {
		t.Fatalf("status_view = %s, want %s", got, want)
	}
}

// queuedScan is the part of a scan's JSON that says how it will run.
type queuedScan struct {
	ID     int64  `json:"id"`
	Level  string `json:"level"`
	Route  string `json:"route"`
	Status string `json:"status"`
}

// A safe scan_start sends the start route the route it always names, which
// the route takes, and the scan is queued to go direct.
func TestScanStartQueuesADirectScan(t *testing.T) {
	handler := testServer(t, slog.New(slog.DiscardHandler)).Handler
	session := mcpSession(t, handler)
	saved := callTool(t, session, "site_change",
		map[string]any{"action": "create", "name": "Shop", "urls": []string{"https://shop.example/"}})
	var site struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal([]byte(saved), &site); err != nil || site.ID == 0 {
		t.Fatalf("site_change create = %s (%v), want the site", saved, err)
	}

	started := callTool(t, session, "scan_start", map[string]any{"site": site.ID})
	var answer struct {
		Scan queuedScan `json:"scan"`
	}
	want := queuedScan{Level: "safe", Route: "direct", Status: "queued"}
	if err := json.Unmarshal([]byte(started), &answer); err != nil || answer.Scan.ID == 0 {
		t.Fatalf("scan_start = %s (%v), want the scan", started, err)
	}
	want.ID = answer.Scan.ID
	if answer.Scan != want {
		t.Fatalf("scan_start started %+v, want %+v", answer.Scan, want)
	}
	// The scan is stored that way, as the API reads it back.
	rec := serveLoopback(handler, http.MethodGet, "/api/v1/scans/"+strconv.FormatInt(want.ID, 10))
	var stored queuedScan
	if err := json.Unmarshal(rec.Body.Bytes(), &stored); rec.Code != http.StatusOK || err != nil || stored != want {
		t.Fatalf("GET the scan = %d %s, want 200 with %+v", rec.Code, rec.Body, want)
	}
}

// confirmation finds the confirmation in scan_start's question.
var confirmation = regexp.MustCompile(`"confirm": "([^"]*)"`)

// An attack scan_start goes through the real API: the first call asks the
// owner and starts nothing, and the call again with its confirmation sends
// the start body the real route takes as confirmed, which queues the scan at
// attack.
func TestScanStartQueuesAnAttackScanOnItsConfirmation(t *testing.T) {
	handler := testServer(t, slog.New(slog.DiscardHandler)).Handler
	session := mcpSession(t, handler)
	saved := callTool(t, session, "site_change",
		map[string]any{"action": "create", "name": "Shop", "urls": []string{"https://shop.example/"}})
	var site struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal([]byte(saved), &site); err != nil || site.ID == 0 {
		t.Fatalf("site_change create = %s (%v), want the site", saved, err)
	}
	args := map[string]any{"site": site.ID, "level": "attack"}

	asked := callTool(t, session, "scan_start", args)
	m := confirmation.FindStringSubmatch(asked)
	if len(m) != 2 || !strings.Contains(asked, "Start an Attack scan of Shop through a direct connection?") {
		t.Fatalf("scan_start at attack = %q, want the question with a confirmation", asked)
	}
	if rec := serveLoopback(handler, http.MethodGet, "/api/v1/sites/"+strconv.FormatInt(site.ID, 10)+"/scans"); rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != "[]" {
		t.Fatalf("the site's scans after the question = %d %s, want none", rec.Code, rec.Body)
	}

	args["confirm"] = m[1]
	started := callTool(t, session, "scan_start", args)
	var answer struct {
		Scan queuedScan `json:"scan"`
	}
	if err := json.Unmarshal([]byte(started), &answer); err != nil || answer.Scan.ID == 0 {
		t.Fatalf("scan_start with its confirmation = %s (%v), want the scan", started, err)
	}
	want := queuedScan{ID: answer.Scan.ID, Level: "attack", Route: "direct", Status: "queued"}
	if answer.Scan != want {
		t.Fatalf("scan_start started %+v, want %+v", answer.Scan, want)
	}
	rec := serveLoopback(handler, http.MethodGet, "/api/v1/scans/"+strconv.FormatInt(want.ID, 10))
	var stored queuedScan
	if err := json.Unmarshal(rec.Body.Bytes(), &stored); rec.Code != http.StatusOK || err != nil || stored != want {
		t.Fatalf("GET the scan = %d %s, want 200 with %+v", rec.Code, rec.Body, want)
	}
}

// serveLoopback sends method path with a JSON body to handler as a same-origin
// request on loopback, which the guard lets through.
func serveLoopback(handler http.Handler, method, path string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader("{}"))
	req.Host = "127.0.0.1:8730"
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func TestWrongMethodOnAnAPIRouteIs405(t *testing.T) {
	handler := testServer(t, slog.New(slog.DiscardHandler)).Handler
	cases := []struct{ method, path string }{
		{http.MethodPatch, "/api/v1/sites/1"},
		{http.MethodPost, "/api/v1/sites/1"},
		{http.MethodPut, "/api/v1/sites"},
		{http.MethodPut, "/api/v1/scans/1"},
		{http.MethodPatch, "/api/v1/scans/1/cancel"},
		{http.MethodDelete, "/api/v1/sites/1/scans"},
		// The UI takes GET and HEAD alone.
		{http.MethodPost, "/"},
		{http.MethodPut, "/sites/1"},
		{http.MethodPost, "/healthz"},
	}
	for _, tc := range cases {
		rec := serveLoopback(handler, tc.method, tc.path)
		if rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s %s = %d, want 405 (body %.80q)", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}
	// The UI still answers the page routes, whether or not it was built in.
	for _, path := range []string{"/", "/sites/1"} {
		if rec := serveLoopback(handler, http.MethodGet, path); rec.Code != http.StatusOK && rec.Code != http.StatusServiceUnavailable {
			t.Errorf("GET %s = %d, want the UI's page or its 503", path, rec.Code)
		}
	}
}

func TestUnknownAPIPathIsAJSON404(t *testing.T) {
	handler := testServer(t, slog.New(slog.DiscardHandler)).Handler
	for _, path := range []string{"/api/", "/api/v1/nope", "/api/v2/sites", "/api/v1/sites/1/nope"} {
		rec := serveLoopback(handler, http.MethodGet, path)
		if rec.Code != http.StatusNotFound || rec.Header().Get("Content-Type") != "application/json" {
			t.Errorf("GET %s = %d %s, want a JSON 404", path, rec.Code, rec.Header().Get("Content-Type"))
			continue
		}
		if got, want := strings.TrimSpace(rec.Body.String()), `{"error":"no such API route","fields":{}}`; got != want {
			t.Errorf("GET %s answered %s, want %s", path, got, want)
		}
	}
	if rec := serveLoopback(handler, http.MethodHead, "/api/v1/nope"); rec.Code != http.StatusNotFound {
		t.Errorf("HEAD /api/v1/nope = %d, want 404", rec.Code)
	}
}
