// Command outrider is the Outrider server.
//
// With no arguments it serves the dashboard and /healthz on OUTRIDER_LISTEN
// (default :8730) until SIGINT or SIGTERM, then drains in-flight requests.
// OUTRIDER_LOG_LEVEL (debug, info, warn or error, default info) sets the level
// of its JSON log on stderr. `outrider healthcheck` probes that server and
// exits 0 when it answers.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"outrider/internal/health"
	"outrider/internal/platform/buildinfo"
	"outrider/internal/platform/httpserve"
	"outrider/internal/platform/logging"
	"outrider/internal/webui"
)

const (
	listenEnv     = "OUTRIDER_LISTEN"
	defaultListen = ":8730"

	readHeaderTimeout = 10 * time.Second
	readTimeout       = 30 * time.Second
	writeTimeout      = 30 * time.Second
	idleTimeout       = 120 * time.Second
	// shutdownTimeout bounds the drain after a signal. A request still
	// running then is cut off.
	shutdownTimeout = 15 * time.Second
)

func main() {
	os.Exit(run(os.Args[1:]))
}

// run dispatches on the arguments and returns the exit code, 2 for bad usage.
func run(args []string) int {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	switch {
	case len(args) == 0:
		return runServer(ctx, os.Getenv)
	case len(args) == 1 && args[0] == "healthcheck":
		return healthcheck(ctx, os.Getenv, os.Stdout)
	default:
		fmt.Fprintln(os.Stderr, "usage: outrider [healthcheck]")
		return 2
	}
}

// config is the server's environment, validated.
type config struct {
	listen   string
	logLevel slog.Level
}

// loadConfig reads the server's environment through getenv. The error names
// every bad variable at once.
func loadConfig(getenv func(string) string) (config, error) {
	cfg := config{listen: listenAddr(getenv)}
	var errs []error
	if _, err := httpserve.ListenPort(listenEnv, cfg.listen); err != nil {
		errs = append(errs, err)
	}
	level, err := logging.ParseLevel(getenv("OUTRIDER_LOG_LEVEL"))
	if err != nil {
		errs = append(errs, err)
	}
	cfg.logLevel = level
	return cfg, errors.Join(errs...)
}

// listenAddr is OUTRIDER_LISTEN, or defaultListen when it is unset or empty.
func listenAddr(getenv func(string) string) string {
	if listen := getenv(listenEnv); listen != "" {
		return listen
	}
	return defaultListen
}

// runServer loads the config, listens, and serves until ctx is cancelled. It
// returns the exit code.
func runServer(ctx context.Context, getenv func(string) string) int {
	cfg, err := loadConfig(getenv)
	if err != nil {
		// The configured level is unknown while the config is bad.
		logging.New(slog.LevelInfo).ErrorContext(ctx, "invalid configuration", "error", err)
		return 1
	}
	logger := logging.New(cfg.logLevel)
	// health and webui log through the default logger.
	slog.SetDefault(logger)
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", cfg.listen)
	if err != nil {
		logger.ErrorContext(ctx, "cannot listen", "listen", cfg.listen, "error", err)
		return 1
	}
	logger.InfoContext(ctx, "outrider starting",
		"version", buildinfo.Version,
		"commit", buildinfo.Commit,
		"build_time", buildinfo.BuildTime,
		"listen", ln.Addr().String(),
		"log_level", cfg.logLevel.String(),
	)
	return httpserve.Serve(ctx, logger, newServer(logger), ln, shutdownTimeout)
}

// newServer is the HTTP server with every route mounted: /healthz, and the UI
// for everything else.
func newServer(logger *slog.Logger) *http.Server {
	mux := http.NewServeMux()
	mux.Handle("/healthz", health.Handler(buildinfo.Version))
	mux.Handle("/", webui.Handler())
	return &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       readTimeout,
		WriteTimeout:      writeTimeout,
		IdleTimeout:       idleTimeout,
		// The server's own errors (a handler panic, a bad TLS handshake) join
		// the JSON log instead of going to stderr as plain text.
		ErrorLog: slog.NewLogLogger(logger.Handler(), slog.LevelWarn),
	}
}
