// Command outrider-egress is the egress proxy, the scanners' only way out.
//
// With no arguments it serves the proxy on OUTRIDER_EGRESS_LISTEN (default
// :3128) until SIGINT or SIGTERM, then drains in-flight requests and closes
// every tunnel. It reads the scan's scope from OUTRIDER_SCOPE_FILE (default
// /scope/scope.json) and writes refusal logs to OUTRIDER_EGRESS_LOG_DIR
// (default /log). OUTRIDER_EGRESS_MODE is direct (the default), where it
// resolves each host and connects to it, or tor, where it resolves nothing
// and connects only to Tor's SOCKS port at OUTRIDER_EGRESS_TOR_SOCKS, an IP
// address and port that Tor mode requires and direct mode refuses. In both
// modes it answers the server's probe requests, probe.json beside the scope
// file, by fetching the scan's start URLs and writing the verdicts to the log
// directory. OUTRIDER_EGRESS_TEST_ALLOW_CIDR, which only a test sets,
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
	"outrider/internal/platform/safego"
)

const (
	listenEnv        = "OUTRIDER_EGRESS_LISTEN"
	modeEnv          = "OUTRIDER_EGRESS_MODE"
	torSOCKSEnv      = "OUTRIDER_EGRESS_TOR_SOCKS"
	modeDirect       = "direct"
	modeTor          = "tor"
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
	// probePoll is how often egress looks for the server's probe request.
	probePoll = time.Second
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
	// mode is modeDirect or modeTor.
	mode string
	// torSOCKS is Tor's SOCKS port in Tor mode, and the zero AddrPort in
	// direct mode.
	torSOCKS  netip.AddrPort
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
	mode, socks, err := loadMode(getenv)
	if err != nil {
		errs = append(errs, err)
	}
	cfg.mode, cfg.torSOCKS = mode, socks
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

// loadMode reads the mode and, in Tor mode, Tor's SOCKS port, which must be
// an IP address and port since Tor mode resolves no name. Direct mode refuses
// a SOCKS port, since one means the install meant Tor mode, and direct mode
// would send the scan out from its own address.
func loadMode(getenv func(string) string) (string, netip.AddrPort, error) {
	mode := orDefault(getenv(modeEnv), modeDirect)
	socks := getenv(torSOCKSEnv)
	switch mode {
	case modeDirect:
		if socks != "" {
			return mode, netip.AddrPort{}, fmt.Errorf("%s is set, but %s is %s, which never uses Tor", torSOCKSEnv, modeEnv, modeDirect)
		}
		return mode, netip.AddrPort{}, nil
	case modeTor:
		if socks == "" {
			return mode, netip.AddrPort{}, fmt.Errorf("%s is %s, which needs %s, Tor's SOCKS port as an IP address and port", modeEnv, modeTor, torSOCKSEnv)
		}
		addr, err := netip.ParseAddrPort(socks)
		if err != nil {
			return mode, netip.AddrPort{}, fmt.Errorf("%s %q is not an IP address and port, and Tor mode resolves no name: %w", torSOCKSEnv, socks, err)
		}
		if addr.Port() == 0 {
			return mode, netip.AddrPort{}, fmt.Errorf("%s %q: port 0 is not from 1 to 65535", torSOCKSEnv, socks)
		}
		return mode, addr, nil
	}
	return mode, netip.AddrPort{}, fmt.Errorf("%s %q is neither %s nor %s", modeEnv, mode, modeDirect, modeTor)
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
	started := []any{
		"version", buildinfo.Version,
		"commit", buildinfo.Commit,
		"build_time", buildinfo.BuildTime,
		"mode", cfg.mode,
		"listen", ln.Addr().String(),
		"scope_file", cfg.scopeFile,
		"log_dir", cfg.logDir,
		"log_level", cfg.logLevel.String(),
	}
	if cfg.mode == modeTor {
		started = append(started, "tor_socks", cfg.torSOCKS.String())
	}
	logger.InfoContext(ctx, "outrider-egress starting", started...)
	return serve(ctx, logger, newProxy(cfg, logger), ln)
}

// serve runs proxy on ln, with its probes beside it, until ctx is cancelled,
// or until either stops on its own, which stops the other. It returns once
// the server has drained and the probes have stopped: 0 when both stopped
// cleanly, and 1 otherwise.
func serve(ctx context.Context, logger *slog.Logger, proxy *egress.Proxy, ln net.Listener) int {
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	probes := safego.Go(func() error {
		// RunProbes returns only once ctx ends, so probes that stop sooner have
		// panicked. Egress stops with them, and its restart brings them back,
		// rather than leave the server waiting on probes nothing answers.
		defer stop()
		return proxy.RunProbes(ctx, probePoll)
	})
	code := httpserve.Serve(ctx, logger, newServer(logger, proxy), ln, shutdownTimeout)
	stop()
	if err := <-probes; err != nil {
		logger.ErrorContext(ctx, "the start URL probes failed", "error", err)
		return 1
	}
	return code
}

// newProxy builds the proxy cfg describes. In Tor mode it has no Resolver and
// no Dial, so the only connection it can make is to Tor's SOCKS port.
func newProxy(cfg config, logger *slog.Logger) *egress.Proxy {
	proxy := &egress.Proxy{
		ScopePath: cfg.scopeFile,
		LogDir:    cfg.logDir,
		TestAllow: cfg.testAllow,
		Logger:    logger,
	}
	if cfg.mode == modeTor {
		proxy.SOCKS = cfg.torSOCKS
		proxy.SOCKSDial = (&net.Dialer{}).DialContext
		return proxy
	}
	proxy.Resolver = net.DefaultResolver
	proxy.Dial = (&net.Dialer{}).DialContext
	return proxy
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
