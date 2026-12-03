// Command outrider is the Outrider server.
//
// With no arguments it opens the SQLite database at OUTRIDER_DB (default
// /data/outrider.db) and brings its schema up to date, then serves the
// dashboard and /healthz on OUTRIDER_LISTEN (default :8730) until SIGINT or
// SIGTERM, drains in-flight requests and closes the database. The JSON API
// lives under /api/v1 (see site.Routes and finding.Routes). It answers only
// requests whose Host is loopback or an entry of OUTRIDER_HOSTS, a
// comma-separated list of host or host:port, and refuses cross-site writes
// (see httpguard).
// OUTRIDER_LOG_LEVEL (debug, info, warn or error, default info) sets the level
// of its JSON log on stderr. `outrider healthcheck` probes that server and
// exits 0 when it answers.
package main

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"outrider/internal/finding"
	"outrider/internal/health"
	"outrider/internal/platform/buildinfo"
	"outrider/internal/platform/db"
	"outrider/internal/platform/httpguard"
	"outrider/internal/platform/httpserve"
	"outrider/internal/platform/logging"
	"outrider/internal/site"
	"outrider/internal/webui"
)

const (
	listenEnv     = "OUTRIDER_LISTEN"
	defaultListen = ":8730"
	dbEnv         = "OUTRIDER_DB"
	defaultDB     = "/data/outrider.db"
	hostsEnv      = "OUTRIDER_HOSTS"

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
	dbPath   string
	// hosts are the Host values the server answers besides loopback.
	hosts httpguard.Hosts
}

// loadConfig reads the server's environment through getenv. The error names
// every bad variable at once.
func loadConfig(getenv func(string) string) (config, error) {
	cfg := config{listen: listenAddr(getenv), dbPath: cmp.Or(getenv(dbEnv), defaultDB)}
	var errs []error
	if _, err := httpserve.ListenPort(listenEnv, cfg.listen); err != nil {
		errs = append(errs, err)
	}
	level, err := logging.ParseLevel(getenv("OUTRIDER_LOG_LEVEL"))
	if err != nil {
		errs = append(errs, err)
	}
	cfg.logLevel = level
	hosts, err := httpguard.ParseHosts(getenv(hostsEnv))
	if err != nil {
		errs = append(errs, fmt.Errorf("%s: %w", hostsEnv, err))
	}
	cfg.hosts = hosts
	return cfg, errors.Join(errs...)
}

// listenAddr is OUTRIDER_LISTEN, or defaultListen when it is unset or empty.
func listenAddr(getenv func(string) string) string {
	if listen := getenv(listenEnv); listen != "" {
		return listen
	}
	return defaultListen
}

// runServer loads the config, opens the database, listens, and serves until
// ctx is cancelled. It closes the database after the drain and returns the
// exit code.
func runServer(ctx context.Context, getenv func(string) string) (code int) {
	cfg, err := loadConfig(getenv)
	if err != nil {
		// The configured level is unknown while the config is bad.
		logging.New(slog.LevelInfo).ErrorContext(ctx, "invalid configuration", "error", err)
		return 1
	}
	logger := logging.New(cfg.logLevel)
	// health and webui log through the default logger.
	slog.SetDefault(logger)
	database, err := openDB(ctx, cfg.dbPath)
	if err != nil {
		logger.ErrorContext(ctx, "cannot open the database", "path", cfg.dbPath, "error", err)
		return 1
	}
	defer func() {
		if err := database.Close(); err != nil {
			logger.ErrorContext(ctx, "cannot close the database", "path", cfg.dbPath, "error", err)
			code = 1
		}
	}()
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
		"database", cfg.dbPath,
		"hosts", cfg.hosts.String(),
	)
	srv := newServer(logger, cfg.hosts, newSites(database), finding.NewStore(database))
	return httpserve.Serve(ctx, logger, srv, ln, shutdownTimeout)
}

// openDB opens the database at path and brings its schema up to date.
func openDB(ctx context.Context, path string) (*sql.DB, error) {
	database, err := db.Open(ctx, path)
	if err != nil {
		return nil, err
	}
	if err := db.Migrate(ctx, database); err != nil {
		return nil, errors.Join(err, database.Close())
	}
	return database, nil
}

// newServer is the HTTP server with every route mounted, /healthz, the site
// API from sites, the dismissal API from findings and the UI for everything
// else, behind the guard that admits the Host values in hosts.
func newServer(logger *slog.Logger, hosts httpguard.Hosts, sites *site.Store, findings *finding.Store) *http.Server {
	mux := http.NewServeMux()
	mux.Handle("/healthz", health.Handler(buildinfo.Version))
	site.Routes(mux, sites)
	finding.Routes(mux, findings)
	mux.Handle("/", webui.Handler())
	return &http.Server{
		Handler:           httpguard.Middleware(hosts, mux),
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       readTimeout,
		WriteTimeout:      writeTimeout,
		IdleTimeout:       idleTimeout,
		// The server's own errors (a handler panic, a bad TLS handshake) join
		// the JSON log instead of going to stderr as plain text.
		ErrorLog: slog.NewLogLogger(logger.Handler(), slog.LevelWarn),
	}
}

// newSites is the site store on database.
func newSites(database *sql.DB) *site.Store {
	return site.NewStore(database, noActiveScans{})
}

// noActiveScans tells the site store that no site has a scan queued or
// running, which holds while nothing queues a scan. Task 15 replaces it with
// the scan store's HasActive.
type noActiveScans struct{}

// HasActive answers false for every site.
func (noActiveScans) HasActive(context.Context, int64) (bool, error) {
	return false, nil
}
