// Command outrider-egress is the egress proxy, the scanners' only way out.
//
// With no arguments it serves the proxy on OUTRIDER_EGRESS_LISTEN (default
// :3128) until SIGINT or SIGTERM, then drains in-flight requests and closes
// every tunnel. It reads the scan's scope from OUTRIDER_SCOPE_FILE (default
// /scope/scope.json) and writes refusal logs to OUTRIDER_EGRESS_LOG_DIR
// (default /log). OUTRIDER_EGRESS_TEST_ALLOW_CIDR, which only a test sets,
// admits one CIDR of addresses that are not public. OUTRIDER_LOG_LEVEL
// (debug, info, warn or error, default info) sets the level of its JSON log
// on stderr. `outrider-egress healthcheck` probes that proxy and exits 0 when
// it answers.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"runtime/debug"
	"strconv"
	"syscall"
	"time"

	"outrider/internal/egress"
	"outrider/internal/platform/buildinfo"
)

const (
	defaultListen    = ":3128"
	defaultScopeFile = "/scope/scope.json"
	defaultLogDir    = "/log"

	readHeaderTimeout = 10 * time.Second
	// readTimeout and writeTimeout bound a plain HTTP request on the
	// client's side, as the proxy's own deadline bounds it upstream. A
	// tunnel clears both when it takes the connection over.
	readTimeout  = 5 * time.Minute
	writeTimeout = 5 * time.Minute
	idleTimeout  = 120 * time.Second
	// shutdownTimeout bounds the drain after a signal. A request still
	// running then is cut off.
	shutdownTimeout = 15 * time.Second
	// healthcheckTimeout bounds the whole probe, from connect to the last
	// body byte.
	healthcheckTimeout = 3 * time.Second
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
		fmt.Fprintln(os.Stderr, "usage: outrider-egress [healthcheck]")
		return 2
	}
}

// config is the proxy's environment, validated.
type config struct {
	listen    string
	scopeFile string
	logDir    string
	// testAllow is the zero Prefix unless a test set one.
	testAllow netip.Prefix
	logLevel  slog.Level
}

// loadConfig reads the proxy's environment through getenv. The error names
// every bad variable at once.
func loadConfig(getenv func(string) string) (config, error) {
	cfg := config{
		listen:    listenAddr(getenv),
		scopeFile: orDefault(getenv("OUTRIDER_SCOPE_FILE"), defaultScopeFile),
		logDir:    orDefault(getenv("OUTRIDER_EGRESS_LOG_DIR"), defaultLogDir),
	}
	var errs []error
	if _, err := listenPort(cfg.listen); err != nil {
		errs = append(errs, err)
	}
	if s := getenv("OUTRIDER_EGRESS_TEST_ALLOW_CIDR"); s != "" {
		if prefix, err := netip.ParsePrefix(s); err != nil {
			errs = append(errs, fmt.Errorf("OUTRIDER_EGRESS_TEST_ALLOW_CIDR %q is not a CIDR: %w", s, err))
		} else {
			cfg.testAllow = prefix.Masked()
		}
	}
	level, err := parseLogLevel(getenv("OUTRIDER_LOG_LEVEL"))
	if err != nil {
		errs = append(errs, err)
	}
	cfg.logLevel = level
	return cfg, errors.Join(errs...)
}

func orDefault(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

// listenAddr is OUTRIDER_EGRESS_LISTEN, or defaultListen when it is unset or
// empty.
func listenAddr(getenv func(string) string) string {
	return orDefault(getenv("OUTRIDER_EGRESS_LISTEN"), defaultListen)
}

// listenPort is the port of listen, which must be host:port with a numeric
// port from 1 to 65535. The host may be empty. Port 0, a random port, is
// refused because the healthcheck could not find it.
func listenPort(listen string) (int, error) {
	_, port, err := net.SplitHostPort(listen)
	if err != nil {
		return 0, fmt.Errorf("OUTRIDER_EGRESS_LISTEN %q is not host:port: %w", listen, err)
	}
	n, err := strconv.Atoi(port)
	if err != nil {
		return 0, fmt.Errorf("OUTRIDER_EGRESS_LISTEN %q: port %q is not a number: %w", listen, port, err)
	}
	if n < 1 || n > 65535 {
		return 0, fmt.Errorf("OUTRIDER_EGRESS_LISTEN %q: port %d is not from 1 to 65535", listen, n)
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

// runServer loads the config, listens, and serves the proxy until ctx is
// cancelled. It returns the exit code.
func runServer(ctx context.Context, getenv func(string) string) int {
	cfg, err := loadConfig(getenv)
	if err != nil {
		// The configured level is unknown while the config is bad.
		newLogger(slog.LevelInfo).ErrorContext(ctx, "invalid configuration", "error", err)
		return 1
	}
	logger := newLogger(cfg.logLevel)
	if cfg.testAllow.IsValid() {
		logger.WarnContext(ctx, "OUTRIDER_EGRESS_TEST_ALLOW_CIDR is set, so egress admits these addresses although they are not public, which only a test may do",
			"cidr", cfg.testAllow.String())
	}
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", cfg.listen)
	if err != nil {
		logger.ErrorContext(ctx, "cannot listen", "listen", cfg.listen, "error", err)
		return 1
	}
	logger.InfoContext(ctx, "outrider-egress starting",
		"version", buildinfo.Version,
		"commit", buildinfo.Commit,
		"build_time", buildinfo.BuildTime,
		"listen", ln.Addr().String(),
		"scope_file", cfg.scopeFile,
		"log_dir", cfg.logDir,
		"log_level", cfg.logLevel.String(),
	)
	proxy := &egress.Proxy{
		ScopePath: cfg.scopeFile,
		LogDir:    cfg.logDir,
		Resolver:  net.DefaultResolver,
		Dial:      (&net.Dialer{}).DialContext,
		TestAllow: cfg.testAllow,
		Logger:    logger,
	}
	return serve(ctx, logger, newServer(logger, proxy), ln)
}

// newServer is the HTTP server that runs proxy. Shutdown leaves the tunnels
// the proxy took over alone, so it closes them through the proxy.
func newServer(logger *slog.Logger, proxy *egress.Proxy) *http.Server {
	srv := &http.Server{
		Handler:           proxy,
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       readTimeout,
		WriteTimeout:      writeTimeout,
		IdleTimeout:       idleTimeout,
		// The server's own errors join the JSON log instead of going to
		// stderr as plain text.
		ErrorLog: slog.NewLogLogger(logger.Handler(), slog.LevelWarn),
	}
	srv.RegisterOnShutdown(proxy.CloseTunnels)
	return srv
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

// healthcheck probes the proxy that OUTRIDER_EGRESS_LISTEN in getenv
// configures and returns the exit code. It is the runtime image's health
// check, since the image has no shell or curl. A bad OUTRIDER_EGRESS_LISTEN
// fails it, saying why on out.
func healthcheck(ctx context.Context, getenv func(string) string, out io.Writer) int {
	port, err := listenPort(listenAddr(getenv))
	if err != nil {
		fmt.Fprintf(out, "healthcheck: %v\n", err)
		return 1
	}
	// ponytail: always loopback, which reaches a proxy on every interface
	// (":3128", "0.0.0.0:3128"). A proxy bound to one other address would
	// need that address here.
	url := "http://" + net.JoinHostPort("127.0.0.1", strconv.Itoa(port)) + "/healthz"
	ctx, cancel := context.WithTimeout(ctx, healthcheckTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		fmt.Fprintf(out, "healthcheck: %v\n", err)
		return 1
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		fmt.Fprintf(out, "healthcheck: %v\n", err)
		return 1
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		fmt.Fprintf(out, "healthcheck: %s answered %s\n", url, resp.Status)
		return 1
	}
	return 0
}
