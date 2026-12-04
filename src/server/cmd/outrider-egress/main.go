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
	"syscall"
	"time"

	"outrider/internal/egress"
	"outrider/internal/platform/buildinfo"
	"outrider/internal/platform/httpserve"
	"outrider/internal/platform/logging"
)

const (
	listenEnv        = "OUTRIDER_EGRESS_LISTEN"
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
	if _, err := httpserve.ListenPort(listenEnv, cfg.listen); err != nil {
		errs = append(errs, err)
	}
	if s := getenv("OUTRIDER_EGRESS_TEST_ALLOW_CIDR"); s != "" {
		if prefix, err := netip.ParsePrefix(s); err != nil {
			errs = append(errs, fmt.Errorf("OUTRIDER_EGRESS_TEST_ALLOW_CIDR %q is not a CIDR: %w", s, err))
		} else {
			cfg.testAllow = prefix.Masked()
		}
	}
	level, err := logging.ParseLevel(getenv("OUTRIDER_LOG_LEVEL"))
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
	return orDefault(getenv(listenEnv), defaultListen)
}

// runServer loads the config, listens, and serves the proxy until ctx is
// cancelled. It returns the exit code.
func runServer(ctx context.Context, getenv func(string) string) int {
	cfg, err := loadConfig(getenv)
	if err != nil {
		// The configured level is unknown while the config is bad.
		logging.New(slog.LevelInfo).ErrorContext(ctx, "invalid configuration", "error", err)
		return 1
	}
	logger := logging.New(cfg.logLevel)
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
	return httpserve.Serve(ctx, logger, newServer(logger, proxy), ln, shutdownTimeout)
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

// healthcheck probes the proxy that OUTRIDER_EGRESS_LISTEN in getenv
// configures and returns the exit code. A bad OUTRIDER_EGRESS_LISTEN fails
// it, saying why on out.
func healthcheck(ctx context.Context, getenv func(string) string, out io.Writer) int {
	return httpserve.Healthcheck(ctx, listenEnv, listenAddr(getenv), out)
}
