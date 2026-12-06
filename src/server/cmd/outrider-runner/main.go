// Command outrider-runner runs inside each scanner container and runs that
// scanner's jobs.
//
// With no arguments it idles until the server drops a job into the job
// directory, OUTRIDER_JOB_DIR (default /job), then runs the scanner's tool for
// it and reports through the directory, until SIGINT or SIGTERM.
// OUTRIDER_SCANNER, which the image sets, names the scanner and is required.
// OUTRIDER_LOG_LEVEL (debug, info, warn or error, default info) sets the level
// of its JSON log on stderr.
//
// The subcommands serve the image and the people who test it:
//
//	outrider-runner healthcheck   exits 0 when the job directory is writable and the tool runs
//	outrider-runner submit        reads a job as JSON on stdin and submits it
//	outrider-runner status        prints status.json
//	outrider-runner findings      prints findings.json
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"outrider/internal/platform/buildinfo"
	"outrider/internal/platform/logging"
	"outrider/internal/scanner/feroxbuster"
	"outrider/internal/scanner/job"
	"outrider/internal/scanner/nuclei"
	"outrider/internal/scanner/runner"
	"outrider/internal/scanner/testssl"
	"outrider/internal/scanner/zap"
)

const (
	defaultJobDir = "/job"

	pollInterval = time.Second
	heartbeat    = 5 * time.Second
	stopGrace    = 30 * time.Second
	// healthcheckTimeout bounds the adapter's check of its tool.
	healthcheckTimeout = 20 * time.Second
	// maxSubmit bounds the job submit reads, as the job contract bounds
	// job.json.
	maxSubmit = 1 << 20
)

// adapters maps each OUTRIDER_SCANNER value to its adapter's constructor.
var adapters = map[string]func() runner.Adapter{
	feroxbuster.Name: func() runner.Adapter { return feroxbuster.New() },
	nuclei.Name:      func() runner.Adapter { return nuclei.New() },
	testssl.Name:     func() runner.Adapter { return testssl.New() },
	zap.Name:         func() runner.Adapter { return zap.New() },
}

func main() {
	os.Exit(run(os.Args[1:]))
}

// run dispatches on the arguments and returns the exit code, 2 for bad usage.
func run(args []string) int {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	var command func(context.Context, config) int
	switch {
	case len(args) == 0:
		command = runLoop
	case len(args) > 1:
		// Bad usage, which leaves command nil.
	case args[0] == "healthcheck":
		command = func(ctx context.Context, cfg config) int { return healthcheck(ctx, cfg, os.Stdout) }
	case args[0] == "submit":
		command = func(_ context.Context, cfg config) int { return submit(cfg, os.Stdin, os.Stderr) }
	case args[0] == "status":
		command = func(_ context.Context, cfg config) int { return printStatus(cfg, os.Stdout, os.Stderr) }
	case args[0] == "findings":
		command = func(_ context.Context, cfg config) int { return printFindings(cfg, os.Stdout, os.Stderr) }
	}
	if command == nil {
		fmt.Fprintln(os.Stderr, "usage: outrider-runner [healthcheck | submit | status | findings]")
		return 2
	}
	cfg, err := loadConfig(os.Getenv, adapters)
	if err != nil {
		// The configured level is unknown while the config is bad.
		logging.New(slog.LevelInfo).ErrorContext(ctx, "invalid configuration", "error", err)
		return 1
	}
	return command(ctx, cfg)
}

// config is the runner's environment, validated.
type config struct {
	scanner  string
	adapter  runner.Adapter
	dir      job.Dir
	logLevel slog.Level
}

// loadConfig reads the runner's environment through getenv and builds the
// adapter that OUTRIDER_SCANNER names from known. The error names every bad
// variable at once.
func loadConfig(getenv func(string) string, known map[string]func() runner.Adapter) (config, error) {
	cfg := config{scanner: getenv("OUTRIDER_SCANNER"), dir: job.NewDir(defaultJobDir)}
	if dir := getenv("OUTRIDER_JOB_DIR"); dir != "" {
		cfg.dir = job.NewDir(dir)
	}
	var errs []error
	newAdapter, ok := known[cfg.scanner]
	switch {
	case cfg.scanner == "":
		errs = append(errs, errors.New("OUTRIDER_SCANNER is not set"))
	case !ok:
		errs = append(errs, fmt.Errorf("OUTRIDER_SCANNER %q names no scanner this runner has an adapter for", cfg.scanner))
	default:
		cfg.adapter = newAdapter()
	}
	level, err := logging.ParseLevel(getenv("OUTRIDER_LOG_LEVEL"))
	if err != nil {
		errs = append(errs, err)
	}
	cfg.logLevel = level
	return cfg, errors.Join(errs...)
}

// runLoop runs the scanner's jobs until ctx is cancelled, and returns the exit
// code.
func runLoop(ctx context.Context, cfg config) int {
	logger := logging.New(cfg.logLevel)
	// Adapters log through the default logger.
	slog.SetDefault(logger)
	if err := checkJobDir(cfg.dir); err != nil {
		logger.ErrorContext(ctx, "cannot use the job directory", "error", err)
		return 1
	}
	logger.InfoContext(ctx, "outrider-runner starting",
		"version", buildinfo.Version,
		"commit", buildinfo.Commit,
		"build_time", buildinfo.BuildTime,
		"scanner", cfg.scanner,
		"job_dir", cfg.dir.Path(),
		"log_level", cfg.logLevel.String(),
	)
	r := &runner.Runner{
		Dir:       cfg.dir,
		Adapter:   cfg.adapter,
		Poll:      pollInterval,
		Heartbeat: heartbeat,
		StopGrace: stopGrace,
		Logger:    logger,
	}
	if err := r.Run(ctx); err != nil {
		logger.ErrorContext(ctx, "runner failed", "error", err)
		return 1
	}
	logger.InfoContext(ctx, "stopped")
	return 0
}

// checkJobDir fails unless a file can be created in the job directory.
func checkJobDir(d job.Dir) error {
	f, err := os.CreateTemp(d.Path(), ".healthcheck-")
	if err != nil {
		return fmt.Errorf("job directory %s is not writable: %w", d.Path(), err)
	}
	err = f.Close()
	// The server's Clear may have removed it already.
	if rerr := os.Remove(f.Name()); rerr != nil && !errors.Is(rerr, fs.ErrNotExist) {
		err = errors.Join(err, rerr)
	}
	return err
}

// healthcheck checks the job directory and the tool, and returns the exit
// code. It is the image's health check, and says on out why it failed.
func healthcheck(ctx context.Context, cfg config, out io.Writer) int {
	if err := checkJobDir(cfg.dir); err != nil {
		fmt.Fprintf(out, "healthcheck: %v\n", err)
		return 1
	}
	ctx, cancel := context.WithTimeout(ctx, healthcheckTimeout)
	defer cancel()
	if err := cfg.adapter.Check(ctx); err != nil {
		fmt.Fprintf(out, "healthcheck: %s: %v\n", cfg.scanner, err)
		return 1
	}
	return 0
}

// submit reads a job as JSON from in and submits it to the job directory. It
// returns the exit code, and says on errOut why it failed.
func submit(cfg config, in io.Reader, errOut io.Writer) int {
	var j job.Job
	if err := json.NewDecoder(io.LimitReader(in, maxSubmit)).Decode(&j); err != nil {
		fmt.Fprintf(errOut, "submit: read a job of at most %d bytes from stdin: %v\n", maxSubmit, err)
		return 1
	}
	if err := job.ValidateHeaders(j.Headers); err != nil {
		fmt.Fprintf(errOut, "submit: %v\n", err)
		return 1
	}
	if err := cfg.dir.Submit(j); err != nil {
		fmt.Fprintf(errOut, "submit: %v\n", err)
		return 1
	}
	return 0
}

// printStatus prints status.json to out and returns the exit code.
func printStatus(cfg config, out, errOut io.Writer) int {
	s, ok, err := cfg.dir.Status()
	if err == nil && !ok {
		err = fmt.Errorf("%s holds no %s", cfg.dir.Path(), job.StatusFile)
	}
	return printJSON(out, errOut, "status", s, err)
}

// printFindings prints findings.json to out and returns the exit code.
func printFindings(cfg config, out, errOut io.Writer) int {
	found, err := cfg.dir.Findings()
	return printJSON(out, errOut, "findings", found, err)
}

// printJSON writes v to out as JSON, or err to errOut when err is set, and
// returns the exit code.
func printJSON(out, errOut io.Writer, command string, v any, err error) int {
	if err == nil {
		err = json.NewEncoder(out).Encode(v)
	}
	if err != nil {
		fmt.Fprintf(errOut, "%s: %v\n", command, err)
		return 1
	}
	return 0
}
