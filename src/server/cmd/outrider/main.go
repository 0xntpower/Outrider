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
	"runtime/debug"
	"strconv"
	"syscall"
	"time"

	"outrider/internal/health"
	"outrider/internal/platform/buildinfo"
	"outrider/internal/webui"
)

const (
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
	if _, err := listenPort(cfg.listen); err != nil {
		errs = append(errs, err)
	}
	level, err := parseLogLevel(getenv("OUTRIDER_LOG_LEVEL"))
	if err != nil {
		errs = append(errs, err)
	}
	cfg.logLevel = level
	return cfg, errors.Join(errs...)
}

// listenAddr is OUTRIDER_LISTEN, or defaultListen when it is unset or empty.
func listenAddr(getenv func(string) string) string {
	if listen := getenv("OUTRIDER_LISTEN"); listen != "" {
		return listen
	}
	return defaultListen
}

// listenPort is the port of listen, which must be host:port with a numeric
// port from 1 to 65535. The host may be empty. Port 0, a random port, is
// refused because the healthcheck could not find it.
func listenPort(listen string) (int, error) {
	_, port, err := net.SplitHostPort(listen)
	if err != nil {
		return 0, fmt.Errorf("OUTRIDER_LISTEN %q is not host:port: %w", listen, err)
	}
	n, err := strconv.Atoi(port)
	if err != nil {
		return 0, fmt.Errorf("OUTRIDER_LISTEN %q: port %q is not a number: %w", listen, port, err)
	}
	if n < 1 || n > 65535 {
		return 0, fmt.Errorf("OUTRIDER_LISTEN %q: port %d is not from 1 to 65535", listen, n)
	}
	return n, nil
}

// parseLogLevel reads OUTRIDER_LOG_LEVEL. Empty means info.
func parseLogLevel(s string) (slog.Level, error) {
	switch s {
	case "debug":
		return slog.LevelDebug, nil
	case "", "info":
		return slog.LevelInfo, nil
	case "warn":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	}
	return slog.LevelInfo, fmt.Errorf("OUTRIDER_LOG_LEVEL %q is not one of debug, info, warn, error", s)
}

// newLogger is the process's JSON logger on stderr.
func newLogger(level slog.Level) *slog.Logger {
	return slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
}

// runServer loads the config, listens, and serves until ctx is cancelled. It
// returns the exit code.
func runServer(ctx context.Context, getenv func(string) string) int {
	cfg, err := loadConfig(getenv)
	if err != nil {
		// The configured level is unknown while the config is bad.
		newLogger(slog.LevelInfo).ErrorContext(ctx, "invalid configuration", "error", err)
		return 1
	}
	logger := newLogger(cfg.logLevel)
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
	return serve(ctx, logger, newServer(logger), ln)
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

// serve runs srv on ln until ctx is cancelled, then drains in-flight requests
// for up to shutdownTimeout. It returns 0 after a clean drain, and 1 when
// serving stops on its own or the drain fails.
func serve(ctx context.Context, logger *slog.Logger, srv *http.Server, ln net.Listener) int {
	served := goSafe(func() error { return srv.Serve(ln) })
	select {
	case err := <-served:
		logger.ErrorContext(ctx, "server stopped unexpectedly", "error", err)
		return 1
	case <-ctx.Done():
	}
	logger.InfoContext(ctx, "shutting down", "deadline", shutdownTimeout.String())
	// ctx is already cancelled, and the drain still needs a deadline of its own.
	drainCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownTimeout)
	defer cancel()
	shutdownErr := srv.Shutdown(drainCtx)
	// Serve returns as soon as Shutdown closes the listener, so this wait is
	// short, and the goroutine has ended once it is over.
	serveErr := <-served
	if shutdownErr != nil {
		logger.ErrorContext(ctx, "drain did not finish", "error", shutdownErr)
		return 1
	}
	if !errors.Is(serveErr, http.ErrServerClosed) {
		logger.ErrorContext(ctx, "server stopped with an error", "error", serveErr)
		return 1
	}
	logger.InfoContext(ctx, "stopped")
	return 0
}

// goSafe runs fn in a goroutine and delivers its result on the returned
// channel. A panic in fn is delivered as an error carrying the stack instead
// of crashing the process. The channel holds that one value, so the goroutine
// ends whether or not its owner still receives.
func goSafe(fn func() error) <-chan error {
	done := make(chan error, 1)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				done <- fmt.Errorf("panic: %v\n%s", r, debug.Stack())
			}
		}()
		done <- fn()
	}()
	return done
}
