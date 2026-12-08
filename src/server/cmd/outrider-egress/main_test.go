package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"outrider/internal/egress"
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
	want := config{mode: modeDirect, listen: ":3128", scopeFile: "/scope/scope.json", logDir: "/log", logLevel: slog.LevelInfo}
	if cfg != want {
		t.Fatalf("cfg = %+v, want %+v", cfg, want)
	}
}

func TestLoadConfigReadsTheEnvironment(t *testing.T) {
	cfg, err := loadConfig(env(map[string]string{
		"OUTRIDER_EGRESS_MODE":            "direct",
		"OUTRIDER_EGRESS_LISTEN":          "127.0.0.1:9128",
		"OUTRIDER_SCOPE_FILE":             "/tmp/scope.json",
		"OUTRIDER_EGRESS_LOG_DIR":         "/tmp/log",
		"OUTRIDER_EGRESS_TEST_ALLOW_CIDR": "10.236.2.0/24",
		"OUTRIDER_LOG_LEVEL":              "debug",
	}))
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	want := config{
		mode:      modeDirect,
		listen:    "127.0.0.1:9128",
		scopeFile: "/tmp/scope.json",
		logDir:    "/tmp/log",
		testAllow: netip.MustParsePrefix("10.236.2.0/24"),
		logLevel:  slog.LevelDebug,
	}
	if cfg != want {
		t.Fatalf("cfg = %+v, want %+v", cfg, want)
	}
}

func TestLoadConfigNamesEveryBadField(t *testing.T) {
	_, err := loadConfig(env(map[string]string{
		"OUTRIDER_EGRESS_LISTEN":          "nowhere",
		"OUTRIDER_EGRESS_TEST_ALLOW_CIDR": "10.236.2.0",
		"OUTRIDER_LOG_LEVEL":              "loud",
	}))
	if err == nil {
		t.Fatal("loadConfig accepted a bad listen address, CIDR and log level")
	}
	for _, field := range []string{"OUTRIDER_EGRESS_LISTEN", "OUTRIDER_EGRESS_TEST_ALLOW_CIDR", "OUTRIDER_LOG_LEVEL"} {
		if !strings.Contains(err.Error(), field) {
			t.Fatalf("error %q does not name %s", err, field)
		}
	}
}

func TestLoadConfigRefusesABadListenAddress(t *testing.T) {
	for _, listen := range []string{"3128", ":http", ":0", ":65536", "host:"} {
		if _, err := loadConfig(env(map[string]string{"OUTRIDER_EGRESS_LISTEN": listen})); err == nil {
			t.Fatalf("loadConfig accepted OUTRIDER_EGRESS_LISTEN %q", listen)
		}
	}
}

func TestLoadConfigRefusesABadCIDR(t *testing.T) {
	for _, cidr := range []string{"10.236.2.0", "10.236.2.0/33", "not a cidr", "2001:db8::/129"} {
		if _, err := loadConfig(env(map[string]string{"OUTRIDER_EGRESS_TEST_ALLOW_CIDR": cidr})); err == nil {
			t.Fatalf("loadConfig accepted OUTRIDER_EGRESS_TEST_ALLOW_CIDR %q", cidr)
		}
	}
}

func TestLoadConfigTorMode(t *testing.T) {
	cfg, err := loadConfig(env(map[string]string{
		"OUTRIDER_EGRESS_MODE":      "tor",
		"OUTRIDER_EGRESS_TOR_SOCKS": "10.234.0.2:9050",
	}))
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	want := config{
		mode:      modeTor,
		torSOCKS:  netip.MustParseAddrPort("10.234.0.2:9050"),
		listen:    ":3128",
		scopeFile: "/scope/scope.json",
		logDir:    "/log",
		logLevel:  slog.LevelInfo,
	}
	if cfg != want {
		t.Fatalf("cfg = %+v, want %+v", cfg, want)
	}
}

// T2: Tor mode never starts without Tor's SOCKS port, since it has no other
// way out to fall back on.
func TestLoadConfigTorModeNeedsASOCKSAddress(t *testing.T) {
	getenv := env(map[string]string{"OUTRIDER_EGRESS_MODE": "tor"})
	_, err := loadConfig(getenv)
	if err == nil || !strings.Contains(err.Error(), "OUTRIDER_EGRESS_TOR_SOCKS") {
		t.Fatalf("loadConfig in Tor mode without a SOCKS address = %v, want an error naming OUTRIDER_EGRESS_TOR_SOCKS", err)
	}
	if code := runServer(t.Context(), getenv); code != 1 {
		t.Fatalf("runServer exit = %d, want 1", code)
	}
}

// Tor mode never resolves, so the SOCKS port must be an address already.
func TestLoadConfigRefusesASOCKSHostName(t *testing.T) {
	for _, socks := range []string{"outrider-tor:9050", "localhost:9050"} {
		_, err := loadConfig(env(map[string]string{"OUTRIDER_EGRESS_MODE": "tor", "OUTRIDER_EGRESS_TOR_SOCKS": socks}))
		if err == nil || !strings.Contains(err.Error(), "OUTRIDER_EGRESS_TOR_SOCKS") {
			t.Fatalf("loadConfig with OUTRIDER_EGRESS_TOR_SOCKS %q = %v, want an error naming it", socks, err)
		}
	}
}

func TestLoadConfigRefusesABadSOCKSAddress(t *testing.T) {
	for _, socks := range []string{"10.234.0.2", "10.234.0.2:0", "10.234.0.2:65536", ":9050", "[::1]"} {
		if _, err := loadConfig(env(map[string]string{"OUTRIDER_EGRESS_MODE": "tor", "OUTRIDER_EGRESS_TOR_SOCKS": socks})); err == nil {
			t.Fatalf("loadConfig accepted OUTRIDER_EGRESS_TOR_SOCKS %q", socks)
		}
	}
}

// A SOCKS address in direct mode means the install meant Tor mode and named
// the wrong one, and direct mode would send the scan out from the install's
// own address.
func TestLoadConfigRefusesASOCKSAddressInDirectMode(t *testing.T) {
	for _, mode := range []string{"", "direct"} {
		_, err := loadConfig(env(map[string]string{"OUTRIDER_EGRESS_MODE": mode, "OUTRIDER_EGRESS_TOR_SOCKS": "10.234.0.2:9050"}))
		if err == nil || !strings.Contains(err.Error(), "OUTRIDER_EGRESS_TOR_SOCKS") {
			t.Fatalf("loadConfig in mode %q with a SOCKS address = %v, want an error naming OUTRIDER_EGRESS_TOR_SOCKS", mode, err)
		}
	}
}

func TestLoadConfigRefusesAnUnknownMode(t *testing.T) {
	for _, mode := range []string{"onion", "Tor", "tor ", "socks"} {
		_, err := loadConfig(env(map[string]string{"OUTRIDER_EGRESS_MODE": mode, "OUTRIDER_EGRESS_TOR_SOCKS": "10.234.0.2:9050"}))
		if err == nil || !strings.Contains(err.Error(), "OUTRIDER_EGRESS_MODE") {
			t.Fatalf("loadConfig with OUTRIDER_EGRESS_MODE %q = %v, want an error naming it", mode, err)
		}
	}
}

// E2: in Tor mode the proxy has no resolver and no dialer but Tor's SOCKS
// port, so no path in it can leave any other way.
func TestTorModeBuildsTheProxyWithoutADirectPath(t *testing.T) {
	socks := netip.MustParseAddrPort("10.234.0.2:9050")
	proxy := newProxy(config{mode: modeTor, torSOCKS: socks}, slog.New(slog.DiscardHandler))
	if proxy.Resolver != nil || proxy.Dial != nil || proxy.SOCKS != socks || proxy.SOCKSDial == nil {
		t.Fatalf("Tor mode's proxy has Resolver %v, Dial set %v, SOCKS %v and SOCKSDial set %v, want only SOCKS %v and SOCKSDial",
			proxy.Resolver, proxy.Dial != nil, proxy.SOCKS, proxy.SOCKSDial != nil, socks)
	}
	direct := newProxy(config{mode: modeDirect}, slog.New(slog.DiscardHandler))
	if direct.Resolver == nil || direct.Dial == nil || direct.SOCKS.IsValid() || direct.SOCKSDial != nil {
		t.Fatalf("direct mode's proxy has Resolver %v, Dial set %v, SOCKS %v and SOCKSDial set %v, want a resolver and a dialer only",
			direct.Resolver, direct.Dial != nil, direct.SOCKS, direct.SOCKSDial != nil)
	}
}

func listen(t *testing.T) net.Listener {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	return ln
}

func newTestServer(t *testing.T, logger *slog.Logger) (*egress.Proxy, net.Listener) {
	t.Helper()
	dir := t.TempDir()
	proxy := &egress.Proxy{
		ScopePath: dir + "/scope.json",
		LogDir:    dir,
		Resolver:  net.DefaultResolver,
		Dial:      (&net.Dialer{}).DialContext,
		Logger:    logger,
	}
	return proxy, listen(t)
}

func TestHealthcheckPassesAgainstTheServerThenItStops(t *testing.T) {
	logger := slog.New(slog.DiscardHandler)
	proxy, ln := newTestServer(t, logger)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	exit := make(chan int, 1)
	go func() { exit <- httpserve.Serve(ctx, logger, newServer(logger, proxy), ln, shutdownTimeout) }()

	_, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	getenv := env(map[string]string{"OUTRIDER_EGRESS_LISTEN": ":" + port})
	if code := healthcheck(t.Context(), getenv, &out); code != 0 {
		t.Fatalf("healthcheck exit = %d, output %q, want 0", code, out.String())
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

// http.Server.Shutdown leaves hijacked connections alone, so the server must
// close the proxy's tunnels itself.
func TestServeClosesTunnelsOnShutdown(t *testing.T) {
	logger := slog.New(slog.DiscardHandler)
	proxy, ln := newTestServer(t, logger)
	proxy.TestAllow = netip.MustParsePrefix("127.0.0.0/8")
	upstream := listen(t)
	defer upstream.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := upstream.Accept()
		if err == nil {
			accepted <- c
		}
	}()
	upAddr := upstream.Addr().(*net.TCPAddr)
	if err := egress.WriteScope(proxy.ScopePath, egress.Scope{ScanID: 7, Hosts: []string{"127.0.0.1"}, Ports: []int{upAddr.Port}}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	exit := make(chan int, 1)
	go func() { exit <- httpserve.Serve(ctx, logger, newServer(logger, proxy), ln, shutdownTimeout) }()

	conn, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	target := upAddr.String()
	if _, err := io.WriteString(conn, "CONNECT "+target+" HTTP/1.1\r\nHost: "+target+"\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatalf("CONNECT %s: %v", target, err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT %s = %s, want 200", target, resp.Status)
	}
	up := <-accepted
	defer up.Close()

	cancel()
	if code := <-exit; code != 0 {
		t.Fatalf("serve exit = %d, want 0", code)
	}
	if _, err := br.ReadByte(); !errors.Is(err, io.EOF) {
		t.Fatalf("read from the tunnel after shutdown = %v, want EOF", err)
	}
}

func TestHealthcheckFailsWhenNothingListens(t *testing.T) {
	ln := listen(t)
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	var out bytes.Buffer
	getenv := env(map[string]string{"OUTRIDER_EGRESS_LISTEN": ":" + strconv.Itoa(port)})
	if code := healthcheck(t.Context(), getenv, &out); code != 1 {
		t.Fatalf("healthcheck exit = %d with nothing listening, want 1", code)
	}
}

func TestHealthcheckExitsOneOnABadListenAddress(t *testing.T) {
	getenv := env(map[string]string{"OUTRIDER_EGRESS_LISTEN": "not-an-address"})
	var out bytes.Buffer
	if got := healthcheck(t.Context(), getenv, &out); got != 1 {
		t.Fatalf("exit = %d, want 1", got)
	}
}

// closedPort is an address on loopback where nothing listens.
func closedPort(t *testing.T) netip.AddrPort {
	t.Helper()
	ln := listen(t)
	addr := ln.Addr().(*net.TCPAddr).AddrPort()
	ln.Close()
	return addr
}

// serveProbes serves the proxy cfg describes under scope, asks for the start
// probe of url as the server does, and wants it blocked with reason, since
// nothing answers. Then it wants serve, probes and all, to stop once its
// context ends.
func serveProbes(t *testing.T, cfg config, scope egress.Scope, url, reason string) {
	t.Helper()
	dir := t.TempDir()
	cfg.scopeFile = filepath.Join(dir, "scope", "scope.json")
	cfg.logDir = filepath.Join(dir, "log")
	for _, d := range []string{filepath.Dir(cfg.scopeFile), cfg.logDir} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := egress.WriteScope(cfg.scopeFile, scope); err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.DiscardHandler)
	proxy, ln := newProxy(cfg, logger), listen(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	exit := make(chan int, 1)
	go func() { exit <- serve(ctx, logger, proxy, ln) }()

	probeCtx, probeCancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer probeCancel()
	files := egress.ProbeFile{Dir: filepath.Dir(cfg.scopeFile), LogDir: cfg.logDir, Poll: 10 * time.Millisecond}
	results, err := files.Probe(probeCtx, scope.ScanID, egress.ProbeStart, []string{url})
	want := []egress.ProbeResult{{URL: url, Blocked: true, Reason: reason}}
	if err != nil || !reflect.DeepEqual(results, want) {
		t.Fatalf("Probe = %+v, %v, want %+v", results, err, want)
	}

	cancel()
	select {
	case code := <-exit:
		if code != 0 {
			t.Fatalf("serve exit = %d, want 0", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("serve did not return, with its probes, after its context ended")
	}
}

func TestTorModeServesProbes(t *testing.T) {
	serveProbes(t, config{mode: modeTor, torSOCKS: closedPort(t)},
		egress.Scope{ScanID: 7, Hosts: []string{"site.example"}, Ports: []int{443}, Isolation: "6f1d0c3a9be24e57"},
		"https://site.example/", "no answer through Tor")
}

// Plan A R28: the direct egress serves probes too, and names a host no dial
// reached unreachable.
func TestDirectModeServesProbes(t *testing.T) {
	port := closedPort(t)
	serveProbes(t, config{mode: modeDirect, testAllow: netip.MustParsePrefix("127.0.0.0/8")},
		egress.Scope{ScanID: 7, Hosts: []string{"127.0.0.1"}, Ports: []int{int(port.Port())}},
		"https://"+port.String()+"/", egress.ReasonUnreachable)
}

// panicOn is a log handler that panics on the record whose message is msg,
// which is how a test makes a probe panic, and hands every other record to
// next.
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

// Probes that panic stop the server with them, and egress exits 1 for its
// restart to bring them back.
func TestServeExitsOneWhenTheProbesPanic(t *testing.T) {
	dir := t.TempDir()
	cfg := config{mode: modeTor, torSOCKS: closedPort(t), scopeFile: filepath.Join(dir, "scope.json"), logDir: dir}
	scope := egress.Scope{ScanID: 7, Hosts: []string{"site.example"}, Ports: []int{443}, Isolation: "6f1d0c3a9be24e57"}
	if err := egress.WriteScope(cfg.scopeFile, scope); err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(egress.ProbeRequest{ScanID: 7, Round: egress.ProbeStart, URLs: []string{"https://site.example/"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, egress.ProbeFileName), b, 0o600); err != nil {
		t.Fatal(err)
	}
	proxy := newProxy(cfg, slog.New(panicOn{msg: "a probe got no answer", next: slog.DiscardHandler}))
	ln := listen(t)
	exit := make(chan int, 1)
	go func() { exit <- serve(t.Context(), slog.New(slog.DiscardHandler), proxy, ln) }()

	select {
	case code := <-exit:
		if code != 1 {
			t.Fatalf("serve exit = %d after its probes panicked, want 1", code)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("serve went on after its probes panicked")
	}
}
