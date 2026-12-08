// Command outrider is the Outrider server.
//
// With no arguments it opens the SQLite database at OUTRIDER_DB (default
// /data/outrider.db) and brings its schema up to date, then settles the scans
// a restart interrupted (scan.Service.Recover). It serves the dashboard and
// /healthz on OUTRIDER_LISTEN (default :8730), and runs the scan worker,
// until SIGINT or SIGTERM. Then it drains in-flight requests, waits for the
// worker to stop and closes the database. The JSON API lives under /api/v1
// (see site.Routes, finding.Routes and scan.Routes). It answers only
// requests whose Host is loopback or an entry of OUTRIDER_HOSTS, a
// comma-separated list of host or host:port, and refuses cross-site writes
// (see httpguard). The MCP server for agents answers at /mcp behind the same
// guard (see mcptransport).
// OUTRIDER_LOG_LEVEL (debug, info, warn or error, default info) sets the level
// of its JSON log on stderr. `outrider healthcheck` probes that server and
// exits 0 when it answers.
//
// The worker hands each scanner its jobs in OUTRIDER_JOBS_DIR/<scanner>
// (default /jobs). A direct scan's scope goes to OUTRIDER_SCOPE_FILE (default
// /scope/scope.json), what egress refused comes from OUTRIDER_EGRESS_LOG_DIR
// (default /egress-log), and the scanners send their requests through
// OUTRIDER_EGRESS_PROXY (default http://outrider-egress:3128). A Tor scan
// takes the same three from the Tor egress's settings:
// OUTRIDER_TOR_SCOPE_FILE (default /scope-tor/scope.json),
// OUTRIDER_EGRESS_TOR_LOG_DIR (default /egress-tor-log) and
// OUTRIDER_EGRESS_TOR_PROXY (default http://outrider-egress-tor:3128). The
// two routes may share no directory and no proxy. A Tor scan starts only once
// Tor is ready, bootstrapped and seeing its network live, which the server
// asks through Tor's control socket, OUTRIDER_TOR_CONTROL_SOCKET (default
// /run/tor-control/control.sock), with the cookie Tor writes to
// OUTRIDER_TOR_CONTROL_COOKIE (default /run/tor-control/control.authcookie),
// and which GET /api/v1/status reports. A job directory, a scope file's
// directory, an egress log directory or the control socket's directory that
// is missing, or is not a directory, fails the start.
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
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"outrider/internal/egress"
	"outrider/internal/finding"
	"outrider/internal/health"
	"outrider/internal/platform/buildinfo"
	"outrider/internal/platform/db"
	"outrider/internal/platform/httpguard"
	"outrider/internal/platform/httpjson"
	"outrider/internal/platform/httpserve"
	"outrider/internal/platform/logging"
	"outrider/internal/platform/safego"
	"outrider/internal/platform/torcontrol"
	"outrider/internal/scan"
	"outrider/internal/scanner/feroxbuster"
	"outrider/internal/scanner/job"
	"outrider/internal/scanner/nuclei"
	"outrider/internal/scanner/testssl"
	"outrider/internal/scanner/zap"
	"outrider/internal/site"
	mcptransport "outrider/internal/transport/mcp"
	"outrider/internal/webui"
)

const (
	listenEnv     = "OUTRIDER_LISTEN"
	defaultListen = ":8730"
	dbEnv         = "OUTRIDER_DB"
	defaultDB     = "/data/outrider.db"
	hostsEnv      = "OUTRIDER_HOSTS"

	jobsDirEnv          = "OUTRIDER_JOBS_DIR"
	defaultJobsDir      = "/jobs"
	scopeFileEnv        = "OUTRIDER_SCOPE_FILE"
	defaultScopeFile    = "/scope/scope.json"
	egressLogDirEnv     = "OUTRIDER_EGRESS_LOG_DIR"
	defaultEgressLogDir = "/egress-log"
	egressProxyEnv      = "OUTRIDER_EGRESS_PROXY"
	defaultEgressProxy  = "http://outrider-egress:3128"
	// mcpConfirmKey names the key in the database that signs the MCP
	// server's confirmations.
	mcpConfirmKey = "mcp-confirm"

	torScopeFileEnv        = "OUTRIDER_TOR_SCOPE_FILE"
	defaultTorScopeFile    = "/scope-tor/scope.json"
	egressTorLogDirEnv     = "OUTRIDER_EGRESS_TOR_LOG_DIR"
	defaultEgressTorLogDir = "/egress-tor-log"
	egressTorProxyEnv      = "OUTRIDER_EGRESS_TOR_PROXY"
	defaultEgressTorProxy  = "http://outrider-egress-tor:3128"

	torControlSocketEnv     = "OUTRIDER_TOR_CONTROL_SOCKET"
	defaultTorControlSocket = "/run/tor-control/control.sock"
	torControlCookieEnv     = "OUTRIDER_TOR_CONTROL_COOKIE"
	defaultTorControlCookie = "/run/tor-control/control.authcookie"
	// torControlTimeout bounds each call to Tor's control socket.
	torControlTimeout = 5 * time.Second
	// testRateEnv replaces every job's requests a second. Only the test stacks
	// make.py generates set it, so a scan of the local test target does not
	// wait on the rate meant for a real site.
	testRateEnv = "OUTRIDER_TEST_REQUESTS_PER_SECOND"

	// The scan worker's settings, which scan.Config explains. Stall and
	// Grace outlast the longest a well-behaved runner stays silent.
	workerPoll  = time.Second
	workerStall = 4 * time.Minute
	workerGrace = 4 * time.Minute
	// workerExitSample is how often the worker reads a Tor scan's exits and
	// asks Tor whether it is still ready.
	workerExitSample = 15 * time.Second
	// workerProbeWait is how long the worker waits for egress to probe a
	// scan's start URLs, and probePoll how often it looks for the results.
	workerProbeWait = 10 * time.Minute
	probePoll       = time.Second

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

// scanners are the bundled scanners. Each has its job directory under
// OUTRIDER_JOBS_DIR by its adapter's name, the name its runner and its
// findings carry.
var scanners = []string{feroxbuster.Name, nuclei.Name, testssl.Name, zap.Name}

// config is the server's environment, validated.
type config struct {
	listen   string
	logLevel slog.Level
	dbPath   string
	// hosts are the Host values the server answers besides loopback.
	hosts httpguard.Hosts
	// jobsDir holds a job directory per scanner, named by the scanner.
	jobsDir string
	// scopeFile is where a running direct scan's scope goes for egress.
	scopeFile string
	// egressLogDir holds egress's log of the destinations it refused.
	egressLogDir string
	// egressProxy is the address the scanners send a direct scan's requests
	// through.
	egressProxy string
	// torScopeFile, egressTorLogDir and egressTorProxy are the same three
	// for a Tor scan, whose egress is the Tor egress.
	torScopeFile    string
	egressTorLogDir string
	egressTorProxy  string
	// torControlSocket is Tor's control socket, and torControlCookie the
	// file Tor writes its cookie to.
	torControlSocket string
	torControlCookie string
	// testRate, when above zero, replaces every job's requests a second
	// (OUTRIDER_TEST_REQUESTS_PER_SECOND, test stacks only).
	testRate int
}

// loadConfig reads the server's environment through getenv. The error names
// every bad variable at once.
func loadConfig(getenv func(string) string) (config, error) {
	cfg := config{
		listen:       listenAddr(getenv),
		dbPath:       cmp.Or(getenv(dbEnv), defaultDB),
		jobsDir:      cmp.Or(getenv(jobsDirEnv), defaultJobsDir),
		scopeFile:    cmp.Or(getenv(scopeFileEnv), defaultScopeFile),
		egressLogDir: cmp.Or(getenv(egressLogDirEnv), defaultEgressLogDir),
		egressProxy:  cmp.Or(getenv(egressProxyEnv), defaultEgressProxy),

		torScopeFile:    cmp.Or(getenv(torScopeFileEnv), defaultTorScopeFile),
		egressTorLogDir: cmp.Or(getenv(egressTorLogDirEnv), defaultEgressTorLogDir),
		egressTorProxy:  cmp.Or(getenv(egressTorProxyEnv), defaultEgressTorProxy),

		torControlSocket: cmp.Or(getenv(torControlSocketEnv), defaultTorControlSocket),
		torControlCookie: cmp.Or(getenv(torControlCookieEnv), defaultTorControlCookie),
	}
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
	// Every scanner hands the proxy to its tool, so a bad one fails every job
	// of its route.
	if _, _, err := (job.Job{Proxy: cfg.egressProxy}).ProxyAddress(); err != nil {
		errs = append(errs, fmt.Errorf("%s: %w", egressProxyEnv, err))
	}
	if _, _, err := (job.Job{Proxy: cfg.egressTorProxy}).ProxyAddress(); err != nil {
		errs = append(errs, fmt.Errorf("%s: %w", egressTorProxyEnv, err))
	}
	if err := lanesApart(cfg); err != nil {
		errs = append(errs, err)
	}
	if s := getenv(testRateEnv); s != "" {
		n, err := strconv.Atoi(s)
		// ZAP reads a rate above 1000 a second as no limit at all.
		if err != nil || n < 1 || n > 1000 {
			errs = append(errs, fmt.Errorf("%s is %q, and must be a whole number from 1 to 1000", testRateEnv, s))
		}
		cfg.testRate = n
	}
	return cfg, errors.Join(errs...)
}

// lanesApart names each thing the two routes' settings share: a scope file
// directory, an egress log directory or a proxy. Each route's egress has a
// volume of its own for each directory, and a shared one would hand one
// route's scope or refusals to the other's egress, as a shared proxy would
// its requests.
func lanesApart(cfg config) error {
	var errs []error
	if dir := filepath.Clean(filepath.Dir(cfg.scopeFile)); dir == filepath.Clean(filepath.Dir(cfg.torScopeFile)) {
		errs = append(errs, fmt.Errorf("%s and %s are both in %s, and each route's scope needs a directory of its own",
			scopeFileEnv, torScopeFileEnv, dir))
	}
	if dir := filepath.Clean(cfg.egressLogDir); dir == filepath.Clean(cfg.egressTorLogDir) {
		errs = append(errs, fmt.Errorf("%s and %s are both %s, and each route's egress needs a log directory of its own",
			egressLogDirEnv, egressTorLogDirEnv, dir))
	}
	direct, directErr := proxyOf(cfg.egressProxy)
	tor, torErr := proxyOf(cfg.egressTorProxy)
	if directErr == nil && torErr == nil && direct == tor {
		errs = append(errs, fmt.Errorf("%s and %s both name %s, and each route needs an egress of its own",
			egressProxyEnv, egressTorProxyEnv, direct))
	}
	return errors.Join(errs...)
}

// proxyOf is the proxy address's host, in lowercase, and port, which two
// spellings of one proxy share.
func proxyOf(proxy string) (string, error) {
	host, port, err := (job.Job{Proxy: proxy}).ProxyAddress()
	if err != nil {
		return "", err
	}
	return net.JoinHostPort(strings.ToLower(host), port), nil
}

// listenAddr is OUTRIDER_LISTEN, or defaultListen when it is unset or empty.
func listenAddr(getenv func(string) string) string {
	if listen := getenv(listenEnv); listen != "" {
		return listen
	}
	return defaultListen
}

// runServer loads the config, opens the database, reads the MCP
// confirmation key from it, checks the scan directories, recovers the scans a
// restart interrupted, listens, and serves and runs the scan worker until ctx
// is cancelled. It closes the database after the drain and the worker's stop,
// and returns the exit code.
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
	key, err := db.Key(ctx, database, mcpConfirmKey)
	if err != nil {
		logger.ErrorContext(ctx, "cannot read the MCP confirmation key", "error", err)
		return 1
	}
	if err := checkDirs(cfg); err != nil {
		logger.ErrorContext(ctx, "cannot use the scan directories", "error", err)
		return 1
	}
	srv, scans, err := newServer(logger, cfg, database, key)
	if err != nil {
		logger.ErrorContext(ctx, "cannot set up the server", "error", err)
		return 1
	}
	// Before the server answers, so no scan queued now is taken for one a
	// restart interrupted.
	if err := scans.Recover(ctx); err != nil {
		logger.ErrorContext(ctx, "cannot recover the scans a restart interrupted", "error", err)
		return 1
	}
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
		"jobs_dir", cfg.jobsDir,
		"scope_file", cfg.scopeFile,
		"egress_log_dir", cfg.egressLogDir,
		"egress_proxy", cfg.egressProxy,
		"tor_scope_file", cfg.torScopeFile,
		"egress_tor_log_dir", cfg.egressTorLogDir,
		"egress_tor_proxy", cfg.egressTorProxy,
		"tor_control_socket", cfg.torControlSocket,
	)
	if cfg.testRate > 0 {
		logger.WarnContext(ctx, "a test rate replaces every scan job's requests a second",
			"env", testRateEnv, "requests_per_second", cfg.testRate)
	}
	return serve(ctx, logger, srv, ln, scans)
}

// checkDirs fails unless every directory the scan service uses is there and
// is a directory: each scanner's job directory, for each route its scope
// file's directory and its egress log directory, and the directory of Tor's
// control socket. The error names each one that is not, with the setting it
// comes from. Recover would catch a missing scope directory too, but it only
// logs a job directory it cannot clear, nothing at the start reads an egress
// log, and the socket itself is missing until Tor starts.
func checkDirs(cfg config) error {
	type dir struct{ setting, path string }
	dirs := make([]dir, 0, len(scanners)+5)
	for _, name := range scanners {
		dirs = append(dirs, dir{jobsDirEnv, filepath.Join(cfg.jobsDir, name)})
	}
	dirs = append(dirs,
		dir{scopeFileEnv, filepath.Dir(cfg.scopeFile)}, dir{egressLogDirEnv, cfg.egressLogDir},
		dir{torScopeFileEnv, filepath.Dir(cfg.torScopeFile)}, dir{egressTorLogDirEnv, cfg.egressTorLogDir},
		dir{torControlSocketEnv, filepath.Dir(cfg.torControlSocket)})
	var errs []error
	for _, d := range dirs {
		info, err := os.Stat(d.path)
		switch {
		case err != nil:
			errs = append(errs, fmt.Errorf("%s: %w", d.setting, err))
		case !info.IsDir():
			errs = append(errs, fmt.Errorf("%s: %s is not a directory", d.setting, d.path))
		}
	}
	return errors.Join(errs...)
}

// serve runs the scan worker and srv on ln until ctx is cancelled, or until
// either stops on its own, which stops the other. It returns once the server
// has drained and the worker has stopped: 0 when both stopped cleanly, and 1
// otherwise.
func serve(ctx context.Context, logger *slog.Logger, srv *http.Server, ln net.Listener, scans *scan.Service) int {
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	worker := safego.Go(func() error {
		// Run returns only once ctx ends, so a worker that stops sooner has
		// panicked. The server stops with it, and the restart that follows
		// recovers the scans, rather than queuing scans nothing runs.
		defer stop()
		return scans.Run(ctx)
	})
	code := httpserve.Serve(ctx, logger, srv, ln, shutdownTimeout)
	stop()
	if err := <-worker; err != nil {
		logger.ErrorContext(ctx, "the scan worker failed", "error", err)
		return 1
	}
	return code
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

// newServer is the HTTP server on database with every route mounted:
// /healthz, the site, dismissal and scan APIs, the MCP server at /mcp, whose
// tools call those APIs in process and which signs its confirmations with
// key, a JSON 404 for any other GET under /api/, and the UI for every other
// GET, behind the guard that admits cfg's Host values. It returns the scan
// service its routes drive, whose Recover and Run the caller owns.
//
// Each route takes only its methods, and the UI only GET and HEAD, so a
// request with a method no route takes gets the mux's 405, never a page.
func newServer(logger *slog.Logger, cfg config, database *sql.DB, key []byte) (*http.Server, *scan.Service, error) {
	scanStore := scan.NewStore(database)
	sites := site.NewStore(database, scanStore)
	findings := finding.NewStore(database)
	dirs := make(map[string]scan.Scanner, len(scanners))
	for _, name := range scanners {
		dirs[name] = job.NewDir(filepath.Join(cfg.jobsDir, name))
	}
	scans, err := scan.NewService(scanStore, sites, findings, dirs, lanes(cfg), torClient(cfg), scan.Config{
		Poll: workerPoll, Stall: workerStall, Grace: workerGrace, ExitSample: workerExitSample, ProbeWait: workerProbeWait,
		TestRequestsPerSecond: cfg.testRate,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("set up the scan service: %w", err)
	}
	mux := http.NewServeMux()
	mux.Handle("GET /healthz", health.Handler(buildinfo.Version))
	site.Routes(mux, sites)
	finding.Routes(mux, findings)
	scan.Routes(mux, scans, buildinfo.Version)
	// Stateless, the MCP server answers GET and DELETE with its 405, which
	// keeps them off the UI's page. An any-method pattern would conflict with
	// the UI's GET-only one.
	agents := mcptransport.Handler(mcptransport.Deps{
		API: mux, Key: key, Spent: db.NewSpentConfirmations(database), Version: buildinfo.Version, Log: logger,
	})
	mux.Handle("POST /mcp", agents)
	mux.Handle("GET /mcp", agents)
	mux.Handle("DELETE /mcp", agents)
	mux.HandleFunc("GET /api/", noSuchRoute)
	mux.Handle("GET /", webui.Handler())
	return &http.Server{
		Handler:           httpguard.Middleware(cfg.hosts, mux),
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       readTimeout,
		WriteTimeout:      writeTimeout,
		IdleTimeout:       idleTimeout,
		// The server's own errors (a handler panic, a bad TLS handshake) join
		// the JSON log instead of going to stderr as plain text.
		ErrorLog: slog.NewLogLogger(logger.Handler(), slog.LevelWarn),
	}, scans, nil
}

// lanes are the scan service's two egresses: each route's scope file and
// refusal log, its probes, whose requests go beside the scope file and whose
// results come back in the egress's log directory, and the proxy its jobs
// name.
func lanes(cfg config) map[scan.Route]scan.Lane {
	return map[scan.Route]scan.Lane{
		scan.RouteDirect: {
			Scope: egress.ScopeFile{Path: cfg.scopeFile, LogDir: cfg.egressLogDir},
			Probe: egress.ProbeFile{Dir: filepath.Dir(cfg.scopeFile), LogDir: cfg.egressLogDir, Poll: probePoll},
			Proxy: cfg.egressProxy,
		},
		scan.RouteTor: {
			Scope: egress.ScopeFile{Path: cfg.torScopeFile, LogDir: cfg.egressTorLogDir},
			Probe: egress.ProbeFile{Dir: filepath.Dir(cfg.torScopeFile), LogDir: cfg.egressTorLogDir, Poll: probePoll},
			Proxy: cfg.egressTorProxy,
		},
	}
}

// torClient is the client of Tor's control socket the scan service asks.
func torClient(cfg config) torcontrol.Client {
	return torcontrol.Client{Socket: cfg.torControlSocket, Cookie: cfg.torControlCookie, Timeout: torControlTimeout}
}

// noSuchRoute answers a GET under /api/ that no API route takes. A GET is
// all it answers: an any-method pattern for /api/ would conflict with the
// UI's GET-only one, so another method on such a path gets the mux's 405.
func noSuchRoute(w http.ResponseWriter, r *http.Request) {
	httpjson.Error(r.Context(), w, http.StatusNotFound, "no such API route", nil)
}
