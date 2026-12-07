// Package runner runs the jobs the server drops into a scanner container's job
// directory, one at a time. It runs a job's steps, each one tool run, one
// after another through an Adapter, reports the job's status while they run,
// and writes the findings when the last ends.
package runner

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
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
	// findingsTimeout bounds reading the findings once the last step ended.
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

// Step is one tool run of a job. A job runs its adapter's steps one after
// another in one work directory.
//
// The runner owns the process Command returns: it starts it in a process
// group of its own, reads its output and stops it. Command's ctx bounds only
// the preparation.
type Step struct {
	// Name names the step's tool in the job's errors and the log, such as "katana".
	Name string
	// Phase is the job's phase from the step's start until a line of its
	// output shows another. Empty shows none. The job's errors name it
	// after Name, so two steps of one tool are told apart.
	Phase string
	// Share is the part of the time left before the job's deadline, at the
	// step's start, that the step may run: above 0 and at most 1. The last
	// step's is 1. A step stopped at its share may leave findings unreached,
	// a crawl's included, since a later step finds nothing on a page the
	// crawl never reached: the later steps still run, and the job then ends
	// timed out with every finding partial, as at the deadline.
	Share float64
	// Command prepares the step's run once every step before it ended, and
	// returns it unstarted, built with exec.Command, Stdout and Stderr unset.
	// deadline is when the step must end, and ctx ends then at the latest.
	// A nil command with a nil error skips the step.
	Command func(ctx context.Context, work string, deadline time.Time) (*exec.Cmd, error)
	// Progress returns the phase one line of the step's output shows, or "".
	Progress func(line string) string
	// ExitOK reports whether the step's exit code means its tool finished.
	ExitOK func(code int) bool
	// Short reads work once the step's tool finished, and returns why what
	// it left there covers less than the step was to cover, or nil when it
	// covers it all: a limit of the tool's own cut its run short, such as
	// ZAP's on its active scan, or the tool wrote more than the adapter
	// reads. A finding the step never reached may then be missing, so the
	// job ends timed out with every finding partial, as when a step runs out
	// of its share, and the error names the step. A limit that only bounds
	// a crawl, such as katana's crawl duration, is no cut. An error that
	// leaves it unknown is a cut too. nil for a step with no such limit.
	Short func(work string) error
}

// Adapter is one scanner's tools behind the runner: the variation points of
// the one pipeline every scanner runs through (HRA 3.3). The runner calls one
// method, or one function of a Step, at a time, so an adapter needs no
// locking of its own.
type Adapter interface {
	// Steps returns j's steps in the order they run. The runner calls it
	// once a job, before the first step.
	Steps(j job.Job) ([]Step, error)
	// Findings reads the normalized findings from what the steps left in
	// work. The runner calls it once after the last step ends, for any
	// reason, with a deadline of its own on ctx, since the job's may have
	// passed.
	Findings(ctx context.Context, j job.Job, work string) ([]finding.Finding, error)
	// Version returns the tool's own version.
	Version(ctx context.Context) (string, error)
	// Check reports whether the tool is present and runnable, for the
	// container's healthcheck.
	Check(ctx context.Context) error
}

// Observer is an adapter that reports Observations. The runner calls Observe
// once a job's tool is gone, after Findings, within the findings read's
// deadline, and puts the result on the final status. A failure is logged at
// warn and leaves the status without observations. It never fails the run.
// Observe runs after a failed step or a failed Findings too, and Findings and
// Observe share the one deadline. It does not run for a job refused before
// any step ran, or for one the server abandoned while its steps ran, and a
// job abandoned after them writes no status at all.
//
// Unlike a step's Short, which decides how much of the run the findings
// cover, what Observe returns changes no state, error or finding, and a job
// the runner stopped reports it too. The runner passes it on as it stands,
// so an Observer reports nothing a tool could echo the session into: counts,
// and the certificates of the job's own hosts.
type Observer interface {
	Observe(ctx context.Context, j job.Job, work string) (job.Observations, error)
}

// Runner runs one job at a time from Dir.
//
// The server owns the job's clock: it sets the deadline in job.json, and the
// runner holds the steps to it, each to its share of the time left. A step
// that fails or outlives its share does not stop the job, and the next step
// runs. A step that outlives its share, or whose tool ended its run short
// (Step.Short), may have left findings unreached, so the job then ends timed
// out with every finding partial, as at the deadline, and a comparison never
// takes a finding the run did not reach as fixed. A cancel, the deadline, the
// runner's shutdown or the job's abandonment stops the running step and runs
// no further one.
// The runner never retries a job. A job ends once, in a fixed order:
// findings.json, then the final status, then job.json and work/ are removed.
// A job.json whose status.json is already its own ran before, so the runner
// settles it and never runs it again. At start-up every job found is one an
// earlier runner left, and it fails with "runner restarted" unless its own
// status was already final. A cancel that arrives after the last step's tool
// exited changes nothing.
//
// The server abandons a job by clearing the directory, as it does when it
// restarts. A job whose job.json disappears or names another job while its
// steps run is abandoned: the runner stops the tool as for a cancel, writes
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

// stopReason is why the runner stopped a step's tool. Zero means it did not:
// the tool exited by itself. stopStep stops the step alone, and every other
// reason the whole job.
type stopReason int

const (
	stopCancel stopReason = iota + 1
	stopDeadline
	stopShutdown
	stopAbandoned
	stopStep
)

var stopNames = [...]string{
	stopCancel:    "cancelled",
	stopDeadline:  "deadline passed",
	stopShutdown:  "runner stopping",
	stopAbandoned: "abandoned by the server",
	stopStep:      "the step's share of the time passed",
}

func (s stopReason) String() string {
	return stopNames[s]
}

// endsJob reports whether s stops the whole job, and not only its step.
func (s stopReason) endsJob() bool {
	return s != 0 && s != stopStep
}

// result is how a job ended. An abandoned job has nothing else to report.
// partial is set when the runner stopped the job or a step at its share, or a
// step's tool ended its run short, so its findings may be incomplete.
// observed is what an Observer saw, nil when the adapter is none or its
// Observe failed.
type result struct {
	abandoned bool
	partial   bool
	state     job.State
	err       error
	phase     string
	findings  []finding.Finding
	observed  *job.Observations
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
	redact := Redactor(j.Headers)
	res := r.execute(ctx, logger, j, redact)
	// The server may abandon the job after the last tool exited, while its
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

// execute runs j's steps and collects their findings. A session that
// job.ValidateHeaders refuses fails the job before any step starts, since
// every adapter passes the session to its tools as it stands. The server
// writes job.json without that check. Steps that validate refuses fail it
// there too.
func (r *Runner) execute(ctx context.Context, logger *slog.Logger, j job.Job, redact *strings.Replacer) result {
	if err := job.ValidateHeaders(j.Headers); err != nil {
		return result{state: job.Failed, err: fmt.Errorf("the session: %w", err)}
	}
	steps, err := r.Adapter.Steps(j)
	if err == nil {
		err = validate(steps)
	}
	if err != nil {
		return result{state: job.Failed, err: fmt.Errorf("the job's steps: %w", err)}
	}
	r.writeRunning(ctx, logger, j, "")
	work, err := r.Dir.Work()
	if err != nil {
		return result{state: job.Failed, err: fmt.Errorf("create the work directory: %w", err)}
	}
	res := r.runSteps(ctx, logger, j, steps, work, redact)
	if res.abandoned {
		return res
	}
	r.collect(ctx, logger, j, work, redact, &res)
	return res
}

// validate refuses steps a job cannot run: none, a share outside (0, 1], or
// a last share below 1, which would leave the end of the job's time unused.
func validate(steps []Step) error {
	if len(steps) == 0 {
		return errors.New("the adapter gave no step")
	}
	for _, s := range steps {
		// NaN fails both comparisons, so it is refused too.
		if inRange := s.Share > 0 && s.Share <= 1; !inRange {
			return fmt.Errorf("step %s has a share of %v, outside (0, 1]", s.Name, s.Share)
		}
	}
	if last := steps[len(steps)-1]; last.Share < 1 {
		return fmt.Errorf("the last step, %s, has a share of %v, below 1", last.Name, last.Share)
	}
	return nil
}

// runSteps runs steps in turn in work, each to its share of the job's time.
// A step that fails adds its error and the next one still runs, since a later
// step may still find something, and the job then fails with every step's
// error. A step that runs out of its share, or ends short (Step.Short), adds
// an error that names it, the next one still runs, and the job then times out
// with its findings partial. A stop of the whole job stops the running step
// and runs no further one.
func (r *Runner) runSteps(ctx context.Context, logger *slog.Logger, j job.Job, steps []Step, work string, redact *strings.Replacer) result {
	res := result{state: job.Completed}
	for _, s := range steps {
		stop := r.interrupted(ctx, logger, j)
		if stop == 0 {
			stop = r.runStep(ctx, logger.With("step", s.label()), j, s, work, redact, &res)
		}
		if stop.endsJob() {
			return stopped(stop, res)
		}
		if stop == stopStep {
			res.err = errors.Join(res.err, outOfShare(s))
			res.partial = true
		}
	}
	switch {
	case res.partial:
		res.state = job.TimedOut
	case res.err != nil:
		res.state = job.Failed
	}
	return res
}

// outOfShare is the error of s, a step that ran out of its share.
func outOfShare(s Step) error {
	return fmt.Errorf("%s ran out of its share of the job's time", s.label())
}

// label names s in the job's errors: its tool, and its phase where it has
// one, since several steps can run one tool.
func (s Step) label() string {
	if s.Phase == "" {
		return s.Name
	}
	return s.Name + " (" + s.Phase + ")"
}

// interrupted returns why the job must stop before its next step starts, or
// zero. supervise watches for the same while a step runs.
func (r *Runner) interrupted(ctx context.Context, logger *slog.Logger, j job.Job) stopReason {
	switch {
	case r.abandoned(ctx, logger, j):
		return stopAbandoned
	case r.Dir.CancelRequested():
		return stopCancel
	case !time.Now().Before(j.Deadline):
		return stopDeadline
	case ctx.Err() != nil:
		return stopShutdown
	}
	return 0
}

// runStep runs s, one step of j, in work until its tool exits or the runner
// stops it, and returns why the runner stopped it, zero when it exited by
// itself. The step's error joins res.err, a step that ended short sets
// res.partial, and the last phase its tool showed becomes res.phase. A step
// skipped leaves res as it was.
func (r *Runner) runStep(ctx context.Context, logger *slog.Logger, j job.Job, s Step, work string, redact *strings.Replacer, res *result) stopReason {
	deadline := stepDeadline(time.Now(), j.Deadline, s.Share)
	cmd, err := prepare(ctx, s, work, deadline)
	if err != nil {
		res.err = errors.Join(res.err, fmt.Errorf("prepare %s: %w", s.label(), err))
		return 0
	}
	if cmd == nil {
		logger.InfoContext(ctx, "the step has nothing to run, skipping it")
		return 0
	}
	t, err := start(ctx, logger, s, cmd, redact)
	if err != nil {
		res.err = errors.Join(res.err, err)
		return 0
	}
	// As at a heartbeat, the job.json check keeps the write out of a
	// directory the server cleared, and supervise's first poll then stops
	// the tool.
	if !r.abandoned(ctx, logger, j) {
		r.writeRunning(ctx, logger, j, t.phase())
	}
	stop, waitErr := r.supervise(ctx, logger, j, t, deadline)
	t.end(ctx, logger)
	res.phase = t.phase()
	if stop == 0 {
		// The exit was received from t.exited, so Wait has set ProcessState.
		endStep(s, t.cmd.ProcessState, waitErr, work, res)
	}
	return stop
}

// endStep adds to res how s ended, whose tool exited by itself as ps and
// waitErr show: the exit's error, or once the tool finished, why it ended
// short, which leaves the job's findings partial.
func endStep(s Step, ps *os.ProcessState, waitErr error, work string, res *result) {
	if err := exitErr(s, ps, waitErr); err != nil {
		res.err = errors.Join(res.err, err)
		return
	}
	if s.Short == nil {
		return
	}
	if err := s.Short(work); err != nil {
		res.err = errors.Join(res.err, fmt.Errorf("%s ended short: %w", s.label(), err))
		res.partial = true
	}
}

// stepDeadline returns when a step that starts at now with share must end:
// share of the time left to end, the job's deadline, and end itself at
// share 1.
func stepDeadline(now, end time.Time, share float64) time.Time {
	if share >= 1 {
		return end
	}
	return now.Add(time.Duration(share * float64(end.Sub(now))))
}

// prepare asks s for its command, with the preparation bounded by the step's
// deadline.
func prepare(ctx context.Context, s Step, work string, deadline time.Time) (*exec.Cmd, error) {
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	return s.Command(ctx, work, deadline)
}

// tool is one run of a step's tool: its process, the goroutines that wait for
// it and read its output, and the last phase that output showed.
type tool struct {
	cmd *exec.Cmd
	// out is the read end of the pipe that carries the tool's stdout and
	// stderr.
	out    *os.File
	exited <-chan error
	output <-chan error
	last   atomic.Pointer[string]
}

// start starts cmd, s's tool, in a process group of its own, with stdout and
// stderr on one pipe whose lines go to the debug log and through s.Progress.
// Each line's session values are redacted first. The tool's phase starts as
// s.Phase.
func start(ctx context.Context, logger *slog.Logger, s Step, cmd *exec.Cmd, redact *strings.Replacer) (*tool, error) {
	pr, pw, err := os.Pipe()
	if err != nil {
		return nil, fmt.Errorf("open the output pipe of %s: %w", s.label(), err)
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
		return nil, errors.Join(fmt.Errorf("start %s: %w", s.label(), startErr), pr.Close())
	}
	t := &tool{cmd: cmd, out: pr}
	first := s.Phase
	t.last.Store(&first)
	t.output = safego.Go(func() error {
		return readLines(pr, func(line string) {
			logger.DebugContext(ctx, "tool output", "line", redact.Replace(line))
			if phase := s.Progress(line); phase != "" {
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

// Redactor replaces the session with [redacted] in all the runner passes on
// from a tool: the lines of its output, the error its run ends with and every
// string of its findings, which quote what the site sent back and so can echo
// the session. An adapter uses it to tell the session in what a tool found.
// A tool may echo a header whole or in part, so the redactor replaces each
// header's whole value and its secret pieces: the value of each
// name=value pair of a Cookie, and the credentials after the scheme of an
// Authorization or Proxy-Authorization header. Each goes as it stands, URL-
// and HTML-escaped, and as JSON writes it inside a string, with and without
// the escapes of <, > and & that encoding/json adds by default, since a tool
// that prints JSON, as katana does, escapes a ", a \ and a control character
// in it. Names and schemes stay in clear, and so does a value or a
// piece under minSecret bytes, which would match all over what it is applied
// to: X-Tenant: 1 would rewrite every 1. Longer strings go first: at one
// position the Replacer takes the first that matches, so a string that starts
// another would leave the other's tail in clear.
//
// ponytail: exact strings of 4 bytes or more in those five forms only. A
// shorter value or piece, a value a tool prints in another encoding (Basic
// credentials decoded from base64, a JSON encoder that escapes more than
// encoding/json does), cut short or split across lines gets through. That is
// why tool output is logged at debug level alone.
func Redactor(h job.Headers) *strings.Replacer {
	seen := make(map[string]bool)
	var secrets []string
	add := func(s string) {
		if len(s) < minSecret {
			return
		}
		for _, form := range []string{
			s, url.QueryEscape(s), url.PathEscape(s), html.EscapeString(s),
			jsonString(s, true), jsonString(s, false),
		} {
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

// jsonString returns s as encoding/json writes it inside a string, without
// the quotes, with <, > and & escaped when escapeHTML.
func jsonString(s string, escapeHTML bool) string {
	var b strings.Builder
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(escapeHTML)
	if err := enc.Encode(s); err != nil {
		// encoding/json fails only on a type or value it cannot encode, and
		// every string encodes, whatever its bytes.
		panic("runner: encode a string as JSON: " + err.Error())
	}
	quoted := strings.TrimSuffix(b.String(), "\n")
	return quoted[1 : len(quoted)-1]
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

// supervise waits for a step's tool to exit. Meanwhile it rewrites
// status.json every Heartbeat, and stops the tool when the server cancels or
// abandons the job, the job's deadline or the step's own passes, or ctx
// ends: SIGTERM to the tool's process group, then SIGKILL once
// StopGrace runs out. It returns why it stopped the tool, zero when the tool
// exited by itself, and the tool's exit error. A stop of the whole job
// overrides the step's own stop under way, and an abandonment any stop. No
// status is written after an abandonment.
func (r *Runner) supervise(ctx context.Context, logger *slog.Logger, j job.Job, t *tool, deadline time.Time) (stopReason, error) {
	end := time.NewTimer(time.Until(j.Deadline))
	defer end.Stop()
	// The step's own deadline matters only before the job's.
	var share <-chan time.Time
	if deadline.Before(j.Deadline) {
		timer := time.NewTimer(time.Until(deadline))
		defer timer.Stop()
		share = timer.C
	}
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
			case !stop.endsJob() && r.Dir.CancelRequested():
				reason = stopCancel
			}
		case <-end.C:
			reason = stopDeadline
		case <-share:
			reason = stopStep
		case <-done:
			// A closed channel stays ready, so it is read once.
			done = nil
			reason = stopShutdown
		}
		switch {
		case reason == 0:
		case stop == 0:
			stop = reason
			if stop == stopStep {
				logger.WarnContext(ctx, "the step ran out of its share of the job's time, stopping it", "deadline", deadline)
			} else {
				logger.InfoContext(ctx, "stopping the tool", "reason", stop.String())
			}
			t.signal(ctx, logger, syscall.SIGTERM)
			grace = time.After(r.StopGrace)
		case reason == stopAbandoned || !stop.endsJob():
			// The tool is stopping already, now for the whole job.
			stop = reason
			logger.InfoContext(ctx, "the job stops while its step stops", "reason", stop.String())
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

// exitErr is the error of s, whose tool exited by itself as ps and waitErr
// show, or nil when its exit code means the tool finished.
func exitErr(s Step, ps *os.ProcessState, waitErr error) error {
	switch {
	case ps == nil:
		return fmt.Errorf("wait for %s: %w", s.label(), waitErr)
	case !ps.Exited():
		return fmt.Errorf("%s was killed: %s", s.label(), ps)
	case !s.ExitOK(ps.ExitCode()):
		return fmt.Errorf("%s exited with code %d", s.label(), ps.ExitCode())
	}
	return nil
}

// stopped is how a job ends that the runner stopped for stop, before its
// findings are read, given res, what its steps showed until then. stop is a
// reason that ends the job, never zero or stopStep.
func stopped(stop stopReason, res result) result {
	switch stop {
	case stopAbandoned:
		return result{abandoned: true}
	case stopCancel:
		res.state = job.Cancelled
	case stopDeadline:
		res.state = job.TimedOut
	default:
		// stopShutdown, the one reason left that ends a job.
		res.state, res.err = job.Failed, errors.Join(res.err, errStopped)
	}
	res.partial = true
	return res
}

// collect reads the findings once the last step is gone, then what an
// Observer saw. A failure to read the findings fails the run, unless the
// runner stopped the job, whose state stands with the failure noted. Every
// finding of a run the runner stopped (cancelled, timed out, or cut off by
// the runner's own shutdown) is partial.
func (r *Runner) collect(ctx context.Context, logger *slog.Logger, j job.Job, work string, redact *strings.Replacer, res *result) {
	// A runner that is stopping still collects what the steps found, and a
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
	res.observed = r.observe(ctx, logger, j, work, redact)
}

// observe returns what the adapter saw of the site, or nil when it is no
// Observer or its Observe failed, which is logged at warn with the session
// taken out, since an adapter's error can quote the tool's output.
func (r *Runner) observe(ctx context.Context, logger *slog.Logger, j job.Job, work string, redact *strings.Replacer) *job.Observations {
	o, ok := r.Adapter.(Observer)
	if !ok {
		return nil
	}
	seen, err := o.Observe(ctx, j, work)
	if err != nil {
		logger.WarnContext(ctx, "cannot read what the tool saw, leaving the status without it", "error", redact.Replace(err.Error()))
		return nil
	}
	return &seen
}

// finish ends j in its fixed order: findings.json, then the final status,
// then job.json and work/ go, and the session with them. The findings and the
// status reach the server's database, so redact takes the session out of
// both. The status's observations go as the Observer gave them, since they
// can hold no session (see Observer).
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
	s := job.Status{JobID: j.ID, State: res.state, Phase: res.phase, Observed: res.observed}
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
