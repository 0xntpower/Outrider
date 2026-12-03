package main

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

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
}

func TestLoadConfigReadsTheEnvironment(t *testing.T) {
	cfg, err := loadConfig(env(map[string]string{
		"OUTRIDER_LISTEN":    "127.0.0.1:9000",
		"OUTRIDER_LOG_LEVEL": "debug",
		"OUTRIDER_DB":        "/elsewhere/o.db",
	}))
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	if cfg.listen != "127.0.0.1:9000" || cfg.logLevel != slog.LevelDebug || cfg.dbPath != "/elsewhere/o.db" {
		t.Fatalf("cfg = %+v, want 127.0.0.1:9000 at debug with /elsewhere/o.db", cfg)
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
	}))
	if err == nil {
		t.Fatal("loadConfig accepted a bad listen address and a bad log level")
	}
	for _, field := range []string{"OUTRIDER_LISTEN", "OUTRIDER_LOG_LEVEL"} {
		if !strings.Contains(err.Error(), field) {
			t.Fatalf("error %q does not name %s", err, field)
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

func TestServeAnswersThenStopsWhenCancelled(t *testing.T) {
	logger := slog.New(slog.DiscardHandler)
	ln := listen(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	exit := make(chan int, 1)
	go func() { exit <- httpserve.Serve(ctx, logger, newServer(logger), ln, shutdownTimeout) }()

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
