package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"outrider/internal/egress"
)

func env(vars map[string]string) func(string) string {
	return func(key string) string { return vars[key] }
}

func TestLoadConfigDefaults(t *testing.T) {
	cfg, err := loadConfig(env(nil))
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	want := config{listen: ":3128", scopeFile: "/scope/scope.json", logDir: "/log", logLevel: slog.LevelInfo}
	if cfg != want {
		t.Fatalf("cfg = %+v, want %+v", cfg, want)
	}
}

func TestLoadConfigReadsTheEnvironment(t *testing.T) {
	cfg, err := loadConfig(env(map[string]string{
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
	go func() { exit <- serve(ctx, logger, newServer(logger, proxy), ln) }()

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
	go func() { exit <- serve(ctx, logger, newServer(logger, proxy), ln) }()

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

func TestServeFailsWhenTheListenerFails(t *testing.T) {
	logger := slog.New(slog.DiscardHandler)
	proxy, ln := newTestServer(t, logger)
	ln.Close()
	if code := serve(t.Context(), logger, newServer(logger, proxy), ln); code != 1 {
		t.Fatalf("serve exit = %d on a closed listener, want 1", code)
	}
}

func TestGoSafeDeliversAPanicAsAnError(t *testing.T) {
	err := <-goSafe(func() error { panic("boom") })
	if err == nil || !strings.Contains(err.Error(), "panic: boom") {
		t.Fatalf("err = %v, want the panic delivered as an error", err)
	}
}
