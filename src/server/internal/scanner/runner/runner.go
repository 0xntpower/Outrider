// Package runner runs the jobs the server drops into a scanner container's job
// directory, one at a time. It starts the scanner's tool through an Adapter,
// reports the job's status while the tool runs, and writes the tool's
// findings when it ends.
package runner

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"html"
	"io"
	"log/slog"
	"net/url"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"outrider/internal/finding"
	"outrider/internal/platform/safego"
	"outrider/internal/scanner/job"
)

const (
	// maxLine bounds one line of the tool's output. The rest of a longer line
	// is skipped without being held in memory.
	maxLine = 64 << 10
	// versionTimeout bounds the tool's version query at start-up.
	versionTimeout = time.Minute
	// findingsTimeout bounds reading the findings once the tool has exited.
	findingsTimeout = 2 * time.Minute
	// outputDrain bounds the wait for the tool's output to close once the
	// tool and its process group are gone. Only a process that left the group
	// can still hold it open.
	outputDrain = 5 * time.Second
	// errRestarted is the error of a job an earlier runner left unfinished.
	errRestarted = "runner restarted"
	// redacted is what the redactor puts in place of the session.
	redacted = "[redacted]"
	// minSecret is the shortest value, or piece of one, that the redactor
	// replaces.
	minSecret = 4
)

// errStopped is the error of a job that ran when the runner stopped.
var errStopped = errors.New("runner stopped")

// Adapter is one scanner's tool behind the runner: the variation points of the
// one pipeline every scanner runs through (HRA 3.3). The runner calls one
// method at a time, so an adapter needs no locking of its own.
type Adapter interface {
	// Command prepares the tool's run of j in work, the job's working
	// directory, and returns the command unstarted, built with exec.Command
	// and with Stdout and Stderr unset. The runner owns the process from then
	// on: it starts it in a process group of its own, reads its output and
	// stops it. ctx, which ends at the job's deadline at the latest, bounds
	// only the preparation.
	Command(ctx context.Context, j job.Job, work string) (*exec.Cmd, error)
	// Progress returns the phase text that one line of the tool's output
	// shows, such as "spidering", or "" for a line that shows none.
	Progress(line string) string
	// ExitOK reports whether the tool's exit code means it finished its run.
	ExitOK(code int) bool
	// Findings reads the normalized findings from what the tool left in work.
	// The runner calls it once after the tool exits, for any reason, with a
	// deadline of its own on ctx, since the job's may have passed.
	Findings(ctx context.Context, j job.Job, work string) ([]finding.Finding, error)
	// Version returns the tool's own version.
	Version(ctx context.Context) (string, error)
	// Check reports whether the tool is present and runnable, for the
	// container's healthcheck.
	Check(ctx context.Context) error
}

// Runner runs one job at a time from Dir.
//
// The server owns the job's clock: it sets the deadline in job.json, and the
// runner holds the tool to it. The runner never retries a job. A job ends
// once, in a fixed order: findings.json, then the final status, then job.json
// and work/ are removed. A job.json whose status.json is already its own ran
// before, so the runner settles it and never runs it again. At start-up every
// job found is one an earlier runner left, and it fails with "runner
// restarted" unless its own status was already final. A cancel that arrives
// after the tool exited changes nothing.
//
// The server abandons a job by clearing the directory, as it does when it
// restarts. A job whose job.json disappears or names another job while the
// tool runs is abandoned: the runner stops the tool as for a cancel, writes
// nothing for the job, since the directory now belongs to the server or to
// the next job, removes its work/ and goes back to polling.
//
// Not safe for concurrent use: one Runner per job directory. Set the fields
// before Run, and leave them alone after. Poll, Heartbeat and StopGrace must
// be positive.
type Runner struct {
	Dir     job.Dir
	Adapter Adapter
	// Poll is how often the runner looks for a job, and while a job runs,
	// for a cancel or the job's abandonment.
	Poll time.Duration // 1 s in production
	// Heartbeat is how often status.json is rewritten while the tool runs,
	// whether or not its phase changed.
	Heartbeat time.Duration // 5 s in production
	// StopGrace is how long the tool has after SIGTERM before SIGKILL.
	StopGrace time.Duration // 30 s in production
	Logger    *slog.Logger

	// version is the tool's version, which Run reads once at start-up.
	version string
}

// stopReason is why the runner stopped the tool. Zero means it did not: the
// tool exited by itself.
type stopReason int

const (
	stopCancel stopReason = iota + 1
	stopDeadline
	stopShutdown
	stopAbandoned
)

var stopNames = [...]string{
	stopCancel:    "cancelled",
	stopDeadline:  "deadline passed",
	stopShutdown:  "runner stopping",
	stopAbandoned: "abandoned by the server",
}

func (s stopReason) String() string {
	return stopNames[s]
}

// result is how a job ended. An abandoned job has nothing else to report.
// partial is set when the runner stopped the tool, so its findings may be
// incomplete.
type result struct {
	abandoned bool
	partial   bool
	state     job.State
	err       error
	phase     string
	findings  []finding.Finding
}

// Run settles any job an earlier runner left, asks the tool for its version,
// then polls Dir every Poll and runs each job it finds, until ctx ends. A job
// that runs when ctx ends is stopped and fails with "runner stopped". Run
// returns the version query's error, or nil once ctx ends.
//
// The settling comes first: the container reports healthy before a slow tool
// answers for its version, as ZAP takes about 20 s to, and a job the server
// hands over meanwhile is a new one. A job settled that way has no version in
// its status.
func (r *Runner) Run(ctx context.Context) error {
	r.poll(ctx, true)
	version, err := r.toolVersion(ctx)
	if err != nil {
		return err
	}
	r.version = version
	r.Logger.InfoContext(ctx, "runner started", "tool_version", version, "job_dir", r.Dir.Path())
	tick := time.NewTicker(r.Poll)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
			r.poll(ctx, false)
		}
	}
}

func (r *Runner) toolVersion(ctx context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, versionTimeout)
	defer cancel()
	version, err := r.Adapter.Version(ctx)
	if err != nil {
		return "", fmt.Errorf("read the tool's version: %w", err)
	}
	return version, nil
}

// poll handles what job.json holds. A job that ran before is settled, and at
// start-up every job ran before, under an earlier runner.
func (r *Runner) poll(ctx context.Context, startup bool) {
	j, ok, err := r.Dir.Job()
	switch {
	case err != nil:
		r.discard(ctx, err)
	case !ok:
	case startup || r.ranBefore(ctx, j):
		r.settle(ctx, j)
	case ctx.Err() != nil:
		// A runner that is stopping starts no job.
	default:
		r.runJob(ctx, j)
	}
}

// ranBefore reports whether status.json is j's own, which only a run of j
// writes.
func (r *Runner) ranBefore(ctx context.Context, j job.Job) bool {
	s, ok, err := r.Dir.Status()
	if err != nil {
		r.Logger.WarnContext(ctx, "cannot read status.json, taking the job as new", "job_id", j.ID, "error", err)
		return false
	}
	return ok && s.JobID == j.ID
}

// settle ends j, which ran before. A final status of j's own stays. Any other
// becomes failed, "runner restarted", with no findings.json, since the tool's
// run was lost. Then job.json and work/ go.
func (r *Runner) settle(ctx context.Context, j job.Job) {
	logger := r.Logger.With("job_id", j.ID)
	s, ok, err := r.Dir.Status()
	if err != nil {
		logger.WarnContext(ctx, "cannot read the status of a job that ran before", "error", err)
	}
	if !ok || s.JobID != j.ID || !s.State.Terminal() {
		logger.WarnContext(ctx, "failing a job an earlier runner left unfinished")
		r.writeFinal(ctx, logger, job.Status{JobID: j.ID, State: job.Failed, Error: errRestarted})
	}
	r.cleanup(ctx, logger)
}

// discard removes a job.json that cannot be read, so that it does not hold up
// every later job. No status names the job, whose id is unknown, and the
// server fails it once its status stops changing.
func (r *Runner) discard(ctx context.Context, err error) {
	r.Logger.ErrorContext(ctx, "cannot read job.json, removing it", "error", err)
	r.cleanup(ctx, r.Logger)
}

// runJob runs j to its end.
func (r *Runner) runJob(ctx context.Context, j job.Job) {
	logger := r.Logger.With("job_id", j.ID)
	logger.InfoContext(ctx, "job started", "job", j)
	redact := redactor(j.Headers)
	res := r.execute(ctx, logger, j, redact)
	// The server may abandon the job after the tool exited, while its
	// output drains and its findings are read. finish would then write into
	// the next job's directory and remove the next job's job.json, so the
	// check runs again here, just before the first write.
	if res.abandoned || r.abandoned(ctx, logger, j) {
		r.abandon(ctx, logger)
		return
	}
	r.finish(ctx, logger, j, res, redact)
}

// abandon leaves a job the server abandoned. The directory belongs to the
// server or to the next job now, so nothing is written for this one, and only
// its work/ goes.
func (r *Runner) abandon(ctx context.Context, logger *slog.Logger) {
	if err := r.Dir.RemoveWork(); err != nil {
		logger.ErrorContext(ctx, "cannot remove the work directory", "error", err)
	}
	logger.WarnContext(ctx, "job abandoned by the server")
}

// execute runs the tool for j and collects its findings. A session that
// job.ValidateHeaders refuses fails the job before the tool starts, since
// every adapter passes the session to its tool as it stands. The server writes
// job.json without that check.
func (r *Runner) execute(ctx context.Context, logger *slog.Logger, j job.Job, redact *strings.Replacer) result {
	if err := job.ValidateHeaders(j.Headers); err != nil {
		return result{state: job.Failed, err: fmt.Errorf("the session: %w", err)}
	}
	r.writeRunning(ctx, logger, j, "")
	work, err := r.Dir.Work()
	if err != nil {
		return result{state: job.Failed, err: fmt.Errorf("create the work directory: %w", err)}
	}
	t, err := r.start(ctx, logger, j, work, redact)
	if err != nil {
		return result{state: job.Failed, err: err}
	}
	stop, waitErr := r.supervise(ctx, logger, j, t)
	t.end(ctx, logger)
	// The exit was received from t.exited, so Wait has set ProcessState.
	res := r.outcome(stop, t.cmd.ProcessState, waitErr)
	if res.abandoned {
		return res
	}
	res.phase = t.phase()
	r.collect(ctx, j, work, &res)
	return res
}

// tool is one run of the scanner's tool: its process, the goroutines that wait
// for it and read its output, and the last phase that output showed.
type tool struct {
	cmd *exec.Cmd
	// out is the read end of the pipe that carries the tool's stdout and
	// stderr.
	out    *os.File
	exited <-chan error
	output <-chan error
	last   atomic.Pointer[string]
}

// start starts the tool for j in a process group of its own, with stdout and
// stderr on one pipe whose lines go to the debug log and through Progress.
// Each line's session values are redacted first.
func (r *Runner) start(ctx context.Context, logger *slog.Logger, j job.Job, work string, redact *strings.Replacer) (*tool, error) {
	cmd, err := r.command(ctx, j, work)
	if err != nil {
		return nil, fmt.Errorf("prepare the tool: %w", err)
	}
	pr, pw, err := os.Pipe()
	if err != nil {
		return nil, fmt.Errorf("open the tool's output pipe: %w", err)
	}
	cmd.Stdout, cmd.Stderr = pw, pw
	ownGroup(cmd)
	startErr := cmd.Start()
	// The tool holds its own copy of the write end now, and the read end
	// reaches EOF only once every copy is closed.
	if err := pw.Close(); err != nil {
		logger.WarnContext(ctx, "cannot close the runner's copy of the tool's output", "error", err)
	}
	if startErr != nil {
		return nil, errors.Join(fmt.Errorf("start the tool: %w", startErr), pr.Close())
	}
	t := &tool{cmd: cmd, out: pr}
	t.output = safego.Go(func() error {
		return readLines(pr, func(line string) {
			logger.DebugContext(ctx, "tool output", "line", redact.Replace(line))
			if phase := r.Adapter.Progress(line); phase != "" {
				phase = redact.Replace(phase)
				t.last.Store(&phase)
			}
		})
	})
	t.exited = safego.Go(cmd.Wait)
	// The arguments are not logged, since an adapter may pass the session in
	// them.
	logger.InfoContext(ctx, "tool started", "path", cmd.Path, "pid", cmd.Process.Pid)
	return t, nil
}

// command asks the adapter for the tool's command, with the preparation
// bounded by the job's deadline.
func (r *Runner) command(ctx context.Context, j job.Job, work string) (*exec.Cmd, error) {
	ctx, cancel := context.WithDeadline(ctx, j.Deadline)
	defer cancel()
	return r.Adapter.Command(ctx, j, work)
}

// redactor replaces the session with [redacted] in all the runner passes on
// from a tool: the lines of its output, the error its run ends with and every
// string of its findings, which quote what the site sent back and so can echo
// the session. A tool may echo a header whole or in part, so the redactor
// replaces each header's whole value and its secret pieces: the value of each
// name=value pair of a Cookie, and the credentials after the scheme of an
// Authorization or Proxy-Authorization header. Each goes as it stands, and URL-
// and HTML-escaped. Names and schemes stay in clear, and so does a value or a
// piece under minSecret bytes, which would match all over what it is applied
// to: X-Tenant: 1 would rewrite every 1. Longer strings go first: at one
// position the Replacer takes the first that matches, so a string that starts
// another would leave the other's tail in clear.
//
// ponytail: exact strings of 4 bytes or more in those three forms only. A
// shorter value or piece, a value a tool prints in another encoding (JSON's
// \u escapes, Basic credentials decoded from base64), cut short or split
// across lines gets through. That is why tool output is logged at debug level
// alone.
func redactor(h job.Headers) *strings.Replacer {
	seen := make(map[string]bool)
	var secrets []string
	add := func(s string) {
		if len(s) < minSecret {
			return
		}
		for _, form := range []string{s, url.QueryEscape(s), url.PathEscape(s), html.EscapeString(s)} {
			if form != "" && !seen[form] {
				seen[form] = true
				secrets = append(secrets, form)
			}
		}
	}
	for _, hd := range h {
		add(hd.Value)
		for _, piece := range secretPieces(hd) {
			add(piece)
		}
	}
	slices.SortFunc(secrets, func(a, b string) int { return cmp.Compare(len(b), len(a)) })
	pairs := make([]string, 0, 2*len(secrets))
	for _, s := range secrets {
		pairs = append(pairs, s, redacted)
	}
	return strings.NewReplacer(pairs...)
}

// secretPieces returns the parts of hd's value that a tool may echo on their
// own: a Cookie's value of each name=value pair, without its quotes, or an
// Authorization or Proxy-Authorization header's credentials after its scheme.
func secretPieces(hd job.Header) []string {
	switch strings.ToLower(hd.Name) {
	case "cookie":
		pairs := strings.Split(hd.Value, ";")
		pieces := make([]string, 0, len(pairs))
		for _, pair := range pairs {
			_, value, ok := strings.Cut(pair, "=")
			if !ok {
				value = pair
			}
			pieces = append(pieces, strings.Trim(strings.TrimSpace(value), `"`))
		}
		return pieces
	case "authorization", "proxy-authorization":
		if _, credentials, ok := strings.Cut(strings.TrimSpace(hd.Value), " "); ok {
			return []string{strings.TrimSpace(credentials)}
		}
	}
	return nil
}

// adapterFields names the strings of a finding that its adapter alone sets,
// never from what a site sent back, so they cannot echo the session and
// redactFindings leaves them alone. Severity, also the adapter's own, is no
// string.
var adapterFields = []string{"Scanner", "RuleID", "Confidence"}

// redactFindings replaces the session in every string of every finding in
// found, in place, but for adapterFields.
func redactFindings(found []finding.Finding, redact *strings.Replacer) {
	for i := range found {
		f := &found[i]
		for _, s := range []*string{&f.Host, &f.Title, &f.Description, &f.Solution} {
			*s = redact.Replace(*s)
		}
		for k := range f.References {
			f.References[k] = redact.Replace(f.References[k])
		}
		for k := range f.Locations {
			l := &f.Locations[k]
			for _, s := range []*string{&l.URL, &l.Method, &l.Param, &l.Evidence} {
				*s = redact.Replace(*s)
			}
		}
	}
}

// supervise waits for the tool to exit. Meanwhile it rewrites status.json
// every Heartbeat, and stops the tool when the server cancels or abandons the
// job, the deadline passes or ctx ends: SIGTERM to the tool's process group,
// then SIGKILL once StopGrace runs out. It returns why it stopped the tool,
// zero when the tool exited by itself, and the tool's exit error. An
// abandonment overrides a stop already under way, and no status is written
// after it.
func (r *Runner) supervise(ctx context.Context, logger *slog.Logger, j job.Job, t *tool) (stopReason, error) {
	deadline := time.NewTimer(time.Until(j.Deadline))
	defer deadline.Stop()
	poll := time.NewTicker(r.Poll)
	defer poll.Stop()
	beat := time.NewTicker(r.Heartbeat)
	defer beat.Stop()
	var (
		stop  stopReason
		grace <-chan time.Time
	)
	done := ctx.Done()
	for {
		var reason stopReason
		select {
		case err := <-t.exited:
			return stop, err
		case <-beat.C:
			// The job.json check keeps a heartbeat out of a directory the
			// server cleared since the last poll.
			switch {
			case stop == stopAbandoned:
			case r.abandoned(ctx, logger, j):
				reason = stopAbandoned
			default:
				r.writeRunning(ctx, logger, j, t.phase())
			}
		case <-grace:
			grace = nil
			logger.WarnContext(ctx, "the tool outlived its grace after SIGTERM, killing it", "grace", r.StopGrace.String())
			t.signal(ctx, logger, syscall.SIGKILL)
		case <-poll.C:
			switch {
			case stop != stopAbandoned && r.abandoned(ctx, logger, j):
				reason = stopAbandoned
			case stop == 0 && r.Dir.CancelRequested():
				reason = stopCancel
			}
		case <-deadline.C:
			reason = stopDeadline
		case <-done:
			// A closed channel stays ready, so it is read once.
			done = nil
			reason = stopShutdown
		}
		switch {
		case reason == 0:
		case stop == 0:
			stop = reason
			logger.InfoContext(ctx, "stopping the tool", "reason", stop.String())
			t.signal(ctx, logger, syscall.SIGTERM)
			grace = time.After(r.StopGrace)
		case reason == stopAbandoned:
			stop = reason
			logger.InfoContext(ctx, "the job was abandoned while the tool stops")
		}
	}
}

// abandoned reports whether job.json no longer holds j: the server removed it
// or put another job in its place. A job.json that cannot be read gives no
// verdict, and the job's deadline still bounds it.
func (r *Runner) abandoned(ctx context.Context, logger *slog.Logger, j job.Job) bool {
	current, ok, err := r.Dir.Job()
	if err != nil {
		logger.WarnContext(ctx, "cannot read job.json while the job runs", "error", err)
		return false
	}
	return !ok || current.ID != j.ID
}

func (r *Runner) writeRunning(ctx context.Context, logger *slog.Logger, j job.Job, phase string) {
	s := job.Status{JobID: j.ID, State: job.Running, Phase: phase, Version: r.version, UpdatedAt: time.Now().UTC()}
	if err := r.Dir.WriteStatus(s); err != nil {
		// The next heartbeat writes it again.
		logger.WarnContext(ctx, "cannot write the job's status", "error", err)
	}
}

func (t *tool) phase() string {
	if p := t.last.Load(); p != nil {
		return *p
	}
	return ""
}

func (t *tool) signal(ctx context.Context, logger *slog.Logger, sig syscall.Signal) {
	if err := signalTool(t.cmd.Process, sig); err != nil {
		logger.WarnContext(ctx, "cannot signal the tool", "signal", sig.String(), "error", err)
	}
}

// end kills whatever the tool left running in its process group, then waits
// for its output to close. Output still open after outputDrain is held by a
// process that left the group, and is cut off.
func (t *tool) end(ctx context.Context, logger *slog.Logger) {
	t.signal(ctx, logger, syscall.SIGKILL)
	drain := time.NewTimer(outputDrain)
	defer drain.Stop()
	var err error
	select {
	case err = <-t.output:
	case <-drain.C:
		logger.WarnContext(ctx, "the tool's output stayed open after it exited, closing it", "waited", outputDrain.String())
		t.closeOutput(ctx, logger)
		err = <-t.output
	}
	t.closeOutput(ctx, logger)
	switch {
	case errors.Is(err, safego.ErrPanic):
		logger.ErrorContext(ctx, "reading the tool's output panicked", "error", err)
	case err != nil && !errors.Is(err, os.ErrClosed):
		logger.WarnContext(ctx, "reading the tool's output failed", "error", err)
	}
}

func (t *tool) closeOutput(ctx context.Context, logger *slog.Logger) {
	if err := t.out.Close(); err != nil && !errors.Is(err, os.ErrClosed) {
		logger.WarnContext(ctx, "cannot close the tool's output", "error", err)
	}
}

// outcome is how the tool's run ended, before its findings are read.
func (r *Runner) outcome(stop stopReason, ps *os.ProcessState, waitErr error) result {
	switch stop {
	case stopCancel:
		return result{state: job.Cancelled, partial: true}
	case stopDeadline:
		return result{state: job.TimedOut, partial: true}
	case stopShutdown:
		return result{state: job.Failed, err: errStopped, partial: true}
	case stopAbandoned:
		return result{abandoned: true}
	}
	switch {
	case ps == nil:
		return result{state: job.Failed, err: fmt.Errorf("wait for the tool: %w", waitErr)}
	case !ps.Exited():
		return result{state: job.Failed, err: fmt.Errorf("the tool was killed: %s", ps)}
	case !r.Adapter.ExitOK(ps.ExitCode()):
		return result{state: job.Failed, err: fmt.Errorf("the tool exited with code %d", ps.ExitCode())}
	}
	return result{state: job.Completed}
}

// collect reads the findings once the tool is gone. A failure to read them
// fails the run, unless the runner stopped the tool, whose state stands with
// the failure noted. Every finding of a run the runner stopped (cancelled,
// timed out, or cut off by the runner's own shutdown) is partial.
func (r *Runner) collect(ctx context.Context, j job.Job, work string, res *result) {
	// A runner that is stopping still collects what the tool found, and a
	// run that timed out is past the job's deadline, so the read gets a
	// deadline of its own.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), findingsTimeout)
	defer cancel()
	found, err := r.Adapter.Findings(ctx, j, work)
	if err != nil {
		res.err = errors.Join(res.err, fmt.Errorf("read the tool's findings: %w", err))
		if !res.partial {
			res.state = job.Failed
		}
	}
	if res.partial {
		for i := range found {
			found[i].Partial = true
		}
	}
	res.findings = found
}

// finish ends j in its fixed order: findings.json, then the final status,
// then job.json and work/ go, and the session with them. The findings and the
// status reach the server's database, so redact takes the session out of
// both.
func (r *Runner) finish(ctx context.Context, logger *slog.Logger, j job.Job, res result, redact *strings.Replacer) {
	findings := res.findings
	if findings == nil {
		findings = []finding.Finding{}
	}
	redactFindings(findings, redact)
	if err := r.Dir.WriteFindings(findings); err != nil {
		res.state = job.Failed
		res.err = errors.Join(res.err, fmt.Errorf("write findings.json: %w", err))
	}
	s := job.Status{JobID: j.ID, State: res.state, Phase: res.phase}
	if res.err != nil {
		// An adapter's error can quote the tool's output.
		s.Error = redact.Replace(res.err.Error())
	}
	r.writeFinal(ctx, logger, s)
	r.cleanup(ctx, logger)
	logger.InfoContext(ctx, "job ended", "state", res.state.String(), "findings", len(findings), "error", s.Error)
}

// writeFinal writes s, a job's final status, with the tool's version and the
// time.
func (r *Runner) writeFinal(ctx context.Context, logger *slog.Logger, s job.Status) {
	s.Version = r.version
	s.UpdatedAt = time.Now().UTC()
	if err := r.Dir.WriteStatus(s); err != nil {
		// The server fails the job once its status stops changing.
		logger.ErrorContext(ctx, "cannot write the job's final status", "state", s.State.String(), "error", err)
	}
}

// cleanup removes job.json and work/, which may both hold the session.
func (r *Runner) cleanup(ctx context.Context, logger *slog.Logger) {
	if err := r.Dir.RemoveJob(); err != nil {
		// The next poll finds the job again and settles it, which retries.
		logger.ErrorContext(ctx, "cannot remove job.json", "error", err)
	}
	if err := r.Dir.RemoveWork(); err != nil {
		logger.ErrorContext(ctx, "cannot remove the work directory", "error", err)
	}
}

// readLines calls line with each line of r, without its line ending. A line
// longer than maxLine is cut to its first maxLine bytes, and the rest of it is
// skipped without being held in memory. It returns nil at EOF.
func readLines(r io.Reader, line func(string)) error {
	br := bufio.NewReaderSize(r, maxLine)
	for {
		b, err := br.ReadSlice('\n')
		switch {
		case err == nil:
			line(string(bytes.TrimSuffix(bytes.TrimSuffix(b, []byte("\n")), []byte("\r"))))
		case errors.Is(err, bufio.ErrBufferFull):
			line(string(b))
			switch err := skipLine(br); {
			case errors.Is(err, io.EOF):
				return nil
			case err != nil:
				return err
			}
		case errors.Is(err, io.EOF):
			if len(b) > 0 {
				line(string(b))
			}
			return nil
		default:
			return err
		}
	}
}

// skipLine discards the rest of a line that ReadSlice cut off.
func skipLine(br *bufio.Reader) error {
	for {
		if _, err := br.ReadSlice('\n'); !errors.Is(err, bufio.ErrBufferFull) {
			return err
		}
	}
}
