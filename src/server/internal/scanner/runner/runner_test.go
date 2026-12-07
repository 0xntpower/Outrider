package runner_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io/fs"
	"log/slog"
	"math"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"outrider/internal/finding"
	"outrider/internal/scanner/job"
	"outrider/internal/scanner/runner"
)

// These tests run the runner against real processes, so they stay outside
// synctest and wait on real time. The fake tool is this test binary, started
// with toolEnv set to a mode.
const (
	toolEnv = "OUTRIDER_RUNNER_TEST_TOOL"
	// echoEnv carries the session's value to the fake tool, which prints it
	// as a tool that echoes its request headers would.
	echoEnv = "OUTRIDER_RUNNER_TEST_ECHO"
	// outFile is where the fake tool writes its findings for the fake
	// adapter to read back.
	outFile = "out.json"
	secret  = "session=s3cr3t-value"
)

func TestMain(m *testing.M) {
	if mode := os.Getenv(toolEnv); mode != "" {
		os.Exit(fakeTool(mode))
	}
	os.Exit(m.Run())
}

// fakeTool runs the fake scanner tool in its working directory and returns
// its exit code.
func fakeTool(mode string) int {
	switch mode {
	case "complete":
		// A job's tool starts in a work/ of its own, whatever ran before.
		if entries, err := os.ReadDir("."); err != nil || len(entries) != 0 {
			fmt.Fprintln(os.Stderr, "work/ is not empty at the start:", entries, err)
			return 4
		}
		writeOut()
		fmt.Println("phase:crawling")
		fmt.Println("sent Cookie: " + os.Getenv(echoEnv))
		return 0
	case "json":
		// Prints the session inside JSON, as katana prints each request,
		// once as encoding/json writes it by default, with <, > and &
		// escaped, and once without those escapes.
		writeOut()
		for _, escapeHTML := range []bool{true, false} {
			var b bytes.Buffer
			enc := json.NewEncoder(&b)
			enc.SetEscapeHTML(escapeHTML)
			must(enc.Encode(map[string]string{"Cookie": os.Getenv(echoEnv)}))
			fmt.Print(b.String())
		}
		return 0
	case "ok":
		// Unlike complete, runs in a work/ an earlier step wrote to.
		writeOut()
		fmt.Println("phase:done")
		return 0
	case "fail":
		writeOut()
		fmt.Fprintln(os.Stderr, "something broke")
		return 1
	case "hold":
		// Prints no phase, so the step's own shows, and ends once the test
		// creates release, which it takes back for the next step.
		for {
			if err := os.Remove("release"); err == nil {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		writeOut()
		must(os.WriteFile("held", nil, 0o600))
		return 0
	case "wait":
		term := notifyTerm()
		writeOut()
		fmt.Println("phase:waiting")
		<-term
		return 0
	case "phases":
		term := notifyTerm()
		fmt.Println("phase:one")
		for {
			if _, err := os.Stat("next"); err == nil {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		fmt.Println("phase:two")
		<-term
		return 0
	case "stubborn":
		// Ignores SIGTERM, as does the child it leaves holding its output.
		signal.Ignore(syscall.SIGTERM)
		child := exec.Command(os.Args[0])
		child.Env = append(os.Environ(), toolEnv+"=child")
		child.Stdout = os.Stdout
		must(child.Start())
		must(os.WriteFile("child.pid.tmp", []byte(strconv.Itoa(child.Process.Pid)), 0o600))
		must(os.Rename("child.pid.tmp", "child.pid"))
		fmt.Println("phase:stubborn")
		sleepForever()
	case "child":
		signal.Ignore(syscall.SIGTERM)
		sleepForever()
	}
	fmt.Fprintln(os.Stderr, "unknown fake tool mode", mode)
	return 2
}

func notifyTerm() <-chan os.Signal {
	term := make(chan os.Signal, 1)
	signal.Notify(term, syscall.SIGTERM)
	return term
}

func writeOut() {
	b, err := json.Marshal(toolFindings())
	must(err)
	must(os.WriteFile(outFile, b, 0o600))
}

func sleepForever() {
	for {
		time.Sleep(time.Hour)
	}
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}

func toolFindings() []finding.Finding {
	return []finding.Finding{{
		Scanner:       "fake",
		RuleID:        "10020",
		Host:          "site.example",
		Title:         "Missing anti-clickjacking header",
		Severity:      finding.Medium,
		Locations:     []finding.Location{{URL: "https://site.example/", Method: "GET"}},
		LocationCount: 1,
	}}
}

// fakeStep is one step of the fake adapter: its name, phase and share, and
// the fake tool's mode it starts. The mode skip gives the step no command,
// unprepared fails its preparation and missing names no executable. before,
// when set, runs in the step's Command, once the call is recorded. short,
// when set, is why the step's Short says its tool ended short, and the step
// has no Short without it.
type fakeStep struct {
	name   string
	mode   string
	share  float64
	phase  string
	short  string
	before func()
}

// commandCall is what one call of a step's Command was given and saw.
type commandCall struct {
	step     string
	at       time.Time
	deadline time.Time
	// files are the names work held.
	files []string
}

// fakeAdapter runs steps, or when steps is nil, one step named fake of share
// 1 that starts the fake tool in mode, or in the mode byJob names for the
// job's id. A missing out.json means no findings. beforeFindings, when set,
// runs at the start of every Findings call. The runner calls one method at a
// time, and the test reads what Command and Findings record only after the
// runner stopped.
type fakeAdapter struct {
	mode           string
	byJob          map[string]string
	steps          []fakeStep
	findingsErr    error
	versionErr     error
	beforeFindings func(job.Job)
	// versionAsked, when set, is closed when Version is called, which then
	// answers once versionAnswer is closed.
	versionAsked  chan struct{}
	versionAnswer chan struct{}
	// found, when set, gives the findings in place of the tool's.
	found func(job.Job) []finding.Finding
	// observed is what Observe reports, and observeErr its error.
	observed   job.Observations
	observeErr error

	calls               []commandCall
	findingsCalls       int
	findingsHasDeadline bool
	// shortAsked names the steps whose Short was called, with what work/
	// held then.
	shortAsked []commandCall
	// observeCalls counts Observe's calls. The last one's ctx had a deadline
	// when observeHasDeadline, came after findingsBeforeObserve calls of
	// Findings, and found work/ holding observeFiles.
	observeCalls          int
	observeHasDeadline    bool
	findingsBeforeObserve int
	observeFiles          []string
}

func (a *fakeAdapter) Steps(j job.Job) ([]runner.Step, error) {
	plan := a.steps
	if plan == nil {
		mode := a.mode
		if m, ok := a.byJob[j.ID]; ok {
			mode = m
		}
		plan = []fakeStep{{name: "fake", mode: mode, share: 1}}
	}
	steps := make([]runner.Step, 0, len(plan))
	for _, s := range plan {
		step := runner.Step{
			Name:  s.name,
			Phase: s.phase,
			Share: s.share,
			Command: func(ctx context.Context, work string, deadline time.Time) (*exec.Cmd, error) {
				return a.command(ctx, j, s, work, deadline)
			},
			Progress: fakeProgress,
			ExitOK:   func(code int) bool { return code == 0 },
		}
		if s.short != "" {
			step.Short = func(work string) error {
				files, err := workFiles(work)
				if err != nil {
					return err
				}
				a.shortAsked = append(a.shortAsked, commandCall{step: s.name, at: time.Now(), files: files})
				return errors.New(s.short)
			}
		}
		steps = append(steps, step)
	}
	return steps, nil
}

// workFiles returns the names work holds.
func workFiles(work string) ([]string, error) {
	entries, err := os.ReadDir(work)
	if err != nil {
		return nil, err
	}
	files := make([]string, 0, len(entries))
	for _, e := range entries {
		files = append(files, e.Name())
	}
	return files, nil
}

func (a *fakeAdapter) command(ctx context.Context, j job.Job, s fakeStep, work string, deadline time.Time) (*exec.Cmd, error) {
	files, err := workFiles(work)
	if err != nil {
		return nil, err
	}
	a.calls = append(a.calls, commandCall{step: s.name, at: time.Now(), deadline: deadline, files: files})
	if s.before != nil {
		s.before()
	}
	if end, ok := ctx.Deadline(); !ok || end.After(deadline) {
		return nil, fmt.Errorf("the preparation's context ends at %v, after the step's deadline %v", end, deadline)
	}
	exe := "/nonexistent/fake-tool"
	switch s.mode {
	case "skip":
		return nil, nil
	case "unprepared":
		return nil, errors.New("no plan for the step")
	case "missing":
	default:
		if exe, err = os.Executable(); err != nil {
			return nil, err
		}
	}
	cmd := exec.Command(exe)
	cmd.Dir = work
	// A race-enabled binary sleeps a second before a clean exit, longer than
	// the tests' stopGrace, which would turn every graceful stop into a kill.
	cmd.Env = append(os.Environ(), toolEnv+"="+s.mode, echoEnv+"="+j.Headers[0].Value, "GORACE=atexit_sleep_ms=0")
	return cmd, nil
}

func fakeProgress(line string) string {
	phase, ok := strings.CutPrefix(line, "phase:")
	if !ok {
		return ""
	}
	return phase
}

func (a *fakeAdapter) Findings(ctx context.Context, j job.Job, work string) ([]finding.Finding, error) {
	a.findingsCalls++
	_, a.findingsHasDeadline = ctx.Deadline()
	if a.beforeFindings != nil {
		a.beforeFindings(j)
	}
	if a.findingsErr != nil {
		return nil, a.findingsErr
	}
	if a.found != nil {
		return a.found(j), nil
	}
	b, err := os.ReadFile(filepath.Join(work, outFile))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var found []finding.Finding
	return found, json.Unmarshal(b, &found)
}

func (a *fakeAdapter) Observe(ctx context.Context, _ job.Job, work string) (job.Observations, error) {
	a.observeCalls++
	_, a.observeHasDeadline = ctx.Deadline()
	a.findingsBeforeObserve = a.findingsCalls
	files, err := workFiles(work)
	if err != nil {
		return job.Observations{}, err
	}
	a.observeFiles = files
	return a.observed, a.observeErr
}

func (a *fakeAdapter) Version(context.Context) (string, error) {
	if a.versionAsked != nil {
		close(a.versionAsked)
		<-a.versionAnswer
	}
	return "fake 1.0", a.versionErr
}

func (*fakeAdapter) Check(context.Context) error { return nil }

// lockedBuffer is a log sink the runner and the test share.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

const (
	stopGrace = 300 * time.Millisecond
	// killedMsg is what the runner logs when it kills the tool after the
	// grace.
	killedMsg = "the tool outlived its grace after SIGTERM, killing it"
)

// harness runs a Runner over a fresh job directory until stop or the end of
// the test.
type harness struct {
	t          *testing.T
	dir        string
	d          job.Dir
	log        *lockedBuffer
	once       sync.Once
	stopRunner func()
	done       chan error
	err        error
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	dir := t.TempDir()
	h := &harness{t: t, dir: dir, d: job.NewDir(dir), log: &lockedBuffer{}, done: make(chan error, 1)}
	t.Cleanup(func() {
		if err := h.stop(); err != nil {
			t.Errorf("Run: %v", err)
		}
		if t.Failed() {
			t.Logf("runner log:\n%s", h.log)
		}
	})
	return h
}

// start runs the Runner with a in the background, and returns once it polls
// for jobs.
func (h *harness) start(a runner.Adapter) {
	h.launch(a)
	// Run logs its start once it has settled what an earlier runner left,
	// so a job submitted after it is a new one.
	h.waitLog(`"msg":"runner started"`)
}

// launch runs the Runner with a in the background.
func (h *harness) launch(a runner.Adapter) {
	ctx, cancel := context.WithCancel(context.Background())
	h.stopRunner = cancel
	r := &runner.Runner{
		Dir:       h.d,
		Adapter:   a,
		Poll:      10 * time.Millisecond,
		Heartbeat: 20 * time.Millisecond,
		StopGrace: stopGrace,
		Logger:    slog.New(slog.NewJSONHandler(h.log, &slog.HandlerOptions{Level: slog.LevelDebug})),
	}
	go func() { h.done <- r.Run(ctx) }()
}

// stop stops the runner and returns what Run returned.
func (h *harness) stop() error {
	h.once.Do(func() {
		if h.stopRunner == nil {
			return
		}
		h.stopRunner()
		select {
		case h.err = <-h.done:
		case <-time.After(10 * time.Second):
			h.err = errors.New("Run did not return within 10s of its context ending")
		}
	})
	return h.err
}

func sampleJob(deadline time.Duration) job.Job {
	return job.Job{
		ID:       "7-fake",
		ScanID:   7,
		Scanner:  "fake",
		Level:    job.Safe,
		URLs:     []string{"https://site.example/"},
		Headers:  job.Headers{{Name: "Cookie", Value: secret}},
		Proxy:    "http://outrider-egress:3128",
		Deadline: time.Now().Add(deadline),
		Rate:     job.Rate{RequestsPerSecond: 10, Concurrency: 2},
	}
}

func (h *harness) submit(deadline time.Duration) job.Job {
	h.t.Helper()
	j := sampleJob(deadline)
	if err := h.d.Submit(j); err != nil {
		h.t.Fatalf("Submit: %v", err)
	}
	return j
}

// waitStatus waits for a status that ok accepts.
func (h *harness) waitStatus(what string, ok func(job.Status) bool) job.Status {
	h.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		s, found, err := h.d.Status()
		if err == nil && found && ok(s) {
			return s
		}
		if time.Now().After(deadline) {
			h.t.Fatalf("no %s status within 10s, last %+v (found %v, error %v)", what, s, found, err)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// finished waits for the job's final status, then stops the runner, which
// returns once the job's files are gone.
func (h *harness) finished() job.Status {
	h.t.Helper()
	s := h.waitStatus("final", func(s job.Status) bool { return s.State.Terminal() })
	if err := h.stop(); err != nil {
		h.t.Fatalf("Run: %v", err)
	}
	return s
}

// waitLog waits for the runner's log to hold want.
func (h *harness) waitLog(want string) {
	h.t.Helper()
	for deadline := time.Now().Add(10 * time.Second); !strings.Contains(h.log.String(), want); {
		if time.Now().After(deadline) {
			h.t.Fatalf("the runner did not log %s within 10s", want)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func (h *harness) phase(phase string) job.Status {
	h.t.Helper()
	return h.waitStatus("phase "+phase, func(s job.Status) bool { return s.State == job.Running && s.Phase == phase })
}

func (h *harness) findings() []finding.Finding {
	h.t.Helper()
	found, err := h.d.Findings()
	if err != nil {
		h.t.Fatalf("Findings: %v", err)
	}
	return found
}

// wantLeft checks that the directory holds only names.
func (h *harness) wantLeft(names ...string) {
	h.t.Helper()
	entries, err := os.ReadDir(h.dir)
	if err != nil {
		h.t.Fatal(err)
	}
	got := make([]string, 0, len(entries))
	for _, e := range entries {
		got = append(got, e.Name())
	}
	if !slices.Equal(got, names) {
		h.t.Fatalf("the job directory holds %q, want %q", got, names)
	}
}

func wantState(t *testing.T, s job.Status, state job.State, errText string) {
	t.Helper()
	if s.JobID != "7-fake" || s.State != state || s.Version != "fake 1.0" || !strings.Contains(s.Error, errText) {
		t.Fatalf("status = %+v, want job 7-fake %s at version fake 1.0 with an error holding %q", s, state, errText)
	}
	if errText == "" && s.Error != "" {
		t.Fatalf("status error = %q, want none", s.Error)
	}
}

func partial(found []finding.Finding) []finding.Finding {
	for i := range found {
		found[i].Partial = true
	}
	return found
}

func TestRunnerCompletesAJob(t *testing.T) {
	h := newHarness(t)
	a := &fakeAdapter{mode: "complete"}
	h.start(a)
	j := h.submit(time.Minute)

	wantState(t, h.finished(), job.Completed, "")
	if len(a.calls) != 1 || !a.calls[0].deadline.Equal(j.Deadline) || !a.findingsHasDeadline {
		t.Fatalf("Command's calls = %+v, want one given the job's deadline %v, and Findings had a deadline: %v", a.calls, j.Deadline, a.findingsHasDeadline)
	}
	if got := h.findings(); !reflect.DeepEqual(got, toolFindings()) {
		t.Fatalf("findings = %+v, want %+v", got, toolFindings())
	}
	h.wantLeft(job.FindingsFile, job.StatusFile)
	if !strings.Contains(h.log.String(), "sent Cookie: [redacted]") {
		t.Fatalf("the debug log does not hold the tool's output with the session redacted:\n%s", h.log)
	}
	if strings.Contains(h.log.String(), secret) {
		t.Fatalf("the log holds the session:\n%s", h.log)
	}
}

func TestRunnerFailedExit(t *testing.T) {
	h := newHarness(t)
	h.start(&fakeAdapter{mode: "fail"})
	h.submit(time.Minute)

	wantState(t, h.finished(), job.Failed, "fake exited with code 1")
	if got := h.findings(); !reflect.DeepEqual(got, toolFindings()) {
		t.Fatalf("findings = %+v, want those the tool wrote, %+v", got, toolFindings())
	}
	h.wantLeft(job.FindingsFile, job.StatusFile)
}

func TestRunnerFailsAToolThatCannotStart(t *testing.T) {
	h := newHarness(t)
	h.start(&fakeAdapter{mode: "missing"})
	h.submit(time.Minute)

	wantState(t, h.finished(), job.Failed, "start fake: ")
	if got := h.findings(); len(got) != 0 {
		t.Fatalf("findings = %+v, want none", got)
	}
	h.wantLeft(job.FindingsFile, job.StatusFile)
}

// The server writes job.json without checking the session, so the runner
// checks it before any adapter passes it to its tool. The job fails naming the
// header by its position, and nothing quotes the value.
func TestRunnerFailsAJobWhoseSessionIsRefused(t *testing.T) {
	for name, h := range map[string]job.Headers{
		"line break in a value": {{Name: "Cookie", Value: "a=s3cr3t\r\nX-Injected: 1"}},
		"# in a value":          {{Name: "Cookie", Value: "a=s3cr3t#x"}},
		"repeated name":         {{Name: "Cookie", Value: "a=s3cr3t"}, {Name: "cookie", Value: "b=s3cr3t"}},
	} {
		t.Run(name, func(t *testing.T) {
			hn := newHarness(t)
			a := &fakeAdapter{mode: "complete"}
			hn.start(a)
			j := sampleJob(time.Minute)
			j.Headers = h
			if err := hn.d.Submit(j); err != nil {
				t.Fatalf("Submit: %v", err)
			}

			s := hn.finished()
			wantState(t, s, job.Failed, "the session: header ")
			if len(a.calls) != 0 {
				t.Fatal("the adapter prepared the tool for a session the runner refuses")
			}
			if got := hn.findings(); len(got) != 0 {
				t.Fatalf("findings = %+v, want none", got)
			}
			hn.wantLeft(job.FindingsFile, job.StatusFile)
			if strings.Contains(s.Error, "s3cr3t") || strings.Contains(hn.log.String(), "s3cr3t") {
				t.Fatalf("the status error %q or the log quotes the session:\n%s", s.Error, hn.log)
			}
		})
	}
}

func TestRunnerCancel(t *testing.T) {
	h := newHarness(t)
	h.start(&fakeAdapter{mode: "wait"})
	h.submit(time.Minute)
	h.phase("waiting")
	if err := h.d.Cancel(); err != nil {
		t.Fatalf("Cancel: %v", err)
	}

	wantState(t, h.finished(), job.Cancelled, "")
	if got, want := h.findings(), partial(toolFindings()); !reflect.DeepEqual(got, want) {
		t.Fatalf("findings = %+v, want %+v", got, want)
	}
	h.wantLeft(job.CancelFile, job.FindingsFile, job.StatusFile)
	if strings.Contains(h.log.String(), killedMsg) {
		t.Fatal("the tool was killed, though it ends on SIGTERM")
	}
}

func TestRunnerDeadline(t *testing.T) {
	h := newHarness(t)
	h.start(&fakeAdapter{mode: "wait"})
	h.submit(time.Second)

	wantState(t, h.finished(), job.TimedOut, "")
	if got, want := h.findings(), partial(toolFindings()); !reflect.DeepEqual(got, want) {
		t.Fatalf("findings = %+v, want %+v", got, want)
	}
	h.wantLeft(job.FindingsFile, job.StatusFile)
}

// A runner that stops in the middle of a job ends it rather than leave it
// running for the next runner to find.
func TestRunnerFailsItsJobWhenItStops(t *testing.T) {
	h := newHarness(t)
	h.start(&fakeAdapter{mode: "wait"})
	h.submit(time.Minute)
	h.phase("waiting")
	if err := h.stop(); err != nil {
		t.Fatalf("Run: %v", err)
	}

	s, ok, err := h.d.Status()
	if err != nil || !ok {
		t.Fatalf("Status() = ok %v, %v", ok, err)
	}
	wantState(t, s, job.Failed, "runner stopped")
	if got, want := h.findings(), partial(toolFindings()); !reflect.DeepEqual(got, want) {
		t.Fatalf("findings = %+v, want %+v", got, want)
	}
	h.wantLeft(job.FindingsFile, job.StatusFile)
}

func TestRunnerHeartbeatAndPhase(t *testing.T) {
	h := newHarness(t)
	h.start(&fakeAdapter{mode: "phases"})
	h.submit(time.Minute)

	first := h.phase("one")
	h.waitStatus("later phase one", func(s job.Status) bool {
		return s.Phase == "one" && s.UpdatedAt.After(first.UpdatedAt)
	})
	if err := os.WriteFile(filepath.Join(h.dir, job.WorkDir, "next"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	h.phase("two")
	if err := h.d.Cancel(); err != nil {
		t.Fatalf("Cancel: %v", err)
	}
	s := h.finished()
	wantState(t, s, job.Cancelled, "")
	if s.Phase != "two" {
		t.Fatalf("final phase = %q, want two", s.Phase)
	}
}

// stepStopMsg is what the runner logs when it stops a step at its share of
// the job's time.
const stepStopMsg = `"level":"WARN","msg":"the step ran out of its share of the job's time, stopping it"`

// wantCalls checks that Command was called for steps alone, in that order.
func wantCalls(t *testing.T, a *fakeAdapter, steps ...string) {
	t.Helper()
	got := make([]string, 0, len(a.calls))
	for _, c := range a.calls {
		got = append(got, c.step)
	}
	if !slices.Equal(got, steps) {
		t.Fatalf("Command was called for the steps %q, want %q", got, steps)
	}
}

// Each step runs once the one before it ended, in the same work/, and shows
// its own phase while it runs. The findings are read once, after the last.
func TestRunnerRunsStepsInOrder(t *testing.T) {
	h := newHarness(t)
	a := &fakeAdapter{steps: []fakeStep{
		{name: "first", mode: "hold", share: 0.5, phase: "crawling"},
		{name: "second", mode: "hold", share: 1, phase: "scanning"},
	}}
	h.start(a)
	h.submit(time.Minute)

	for _, phase := range []string{"crawling", "scanning"} {
		h.phase(phase)
		if err := os.WriteFile(filepath.Join(h.dir, job.WorkDir, "release"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	s := h.finished()
	wantState(t, s, job.Completed, "")
	if s.Phase != "scanning" {
		t.Fatalf("final phase = %q, want the last step's, scanning", s.Phase)
	}
	wantCalls(t, a, "first", "second")
	if len(a.calls[0].files) != 0 || !slices.Contains(a.calls[1].files, "held") {
		t.Fatalf("work/ held %q for the first step and %q for the second, want nothing, then what the first wrote", a.calls[0].files, a.calls[1].files)
	}
	if got := h.findings(); a.findingsCalls != 1 || !reflect.DeepEqual(got, toolFindings()) {
		t.Fatalf("findings = %+v from %d reads, want %+v from one", got, a.findingsCalls, toolFindings())
	}
}

func TestRunnerGivesEachStepItsShare(t *testing.T) {
	h := newHarness(t)
	a := &fakeAdapter{steps: []fakeStep{
		{name: "first", mode: "ok", share: 0.5},
		{name: "second", mode: "ok", share: 1},
	}}
	h.start(a)
	start := time.Now()
	j := h.submit(10 * time.Second)

	wantState(t, h.finished(), job.Completed, "")
	wantCalls(t, a, "first", "second")
	if d := a.calls[0].deadline.Sub(start); d < 4*time.Second || d > 5500*time.Millisecond {
		t.Fatalf("the first step's deadline is %v after the start, want half the 10 s left, 4 s to 5.5 s", d)
	}
	if !a.calls[1].deadline.Equal(j.Deadline) {
		t.Fatalf("the last step's deadline = %v, want the job's %v", a.calls[1].deadline, j.Deadline)
	}
}

// A step that hangs past its share, such as a crawl that stalls, is stopped
// there, and the job goes on to the next step. A step stopped at its share
// may have left findings unreached, a crawl's included, since a later step
// finds nothing on a page the crawl never reached, so the job then ends timed
// out with every finding partial, as at the deadline, and with an error that
// names the step, so a comparison never takes an unreached finding as fixed.
func TestRunnerStopsAStepAtItsShareAndGoesOn(t *testing.T) {
	h := newHarness(t)
	a := &fakeAdapter{steps: []fakeStep{
		{name: "first", mode: "wait", share: 0.2, phase: "crawling"},
		{name: "second", mode: "ok", share: 1},
	}}
	h.start(a)
	start := time.Now()
	h.submit(10 * time.Second)

	wantState(t, h.finished(), job.TimedOut, "first (crawling) ran out of its share of the job's time")
	wantCalls(t, a, "first", "second")
	first, second := a.calls[0], a.calls[1]
	if d := first.deadline.Sub(start); d < 2*time.Second || d > 3*time.Second {
		t.Fatalf("the first step's deadline is %v after the start, want a fifth of the 10 s left, near 2 s", d)
	}
	if d := second.at.Sub(first.deadline); d < 0 || d > 2*time.Second {
		t.Fatalf("the second step started %v after the first's deadline, want it to start once the first was stopped there", d)
	}
	if got := h.findings(); !reflect.DeepEqual(got, partial(toolFindings())) {
		t.Fatalf("findings = %+v, want %+v, every one partial", got, partial(toolFindings()))
	}
	if log := h.log.String(); !strings.Contains(log, stepStopMsg) || strings.Contains(log, killedMsg) {
		t.Fatalf("the runner did not log the step's stop at warn, or killed a tool that ends on SIGTERM:\n%s", log)
	}
	// The log names the step as the job's errors do, its phase included,
	// since several steps can run one tool.
	if log := h.log.String(); !strings.Contains(log, `"step":"first (crawling)"`) {
		t.Fatalf("the runner's log does not name the step first (crawling):\n%s", log)
	}
}

// A step whose tool finished but ended its run short, as its Short reads
// what the tool left in work/, may have left findings unreached too. The
// next step still runs, and the job ends timed out with every finding
// partial and an error that names the step and why. A step whose tool failed
// or ran out of its share is never asked, since its state says so already.
func TestRunnerTimesOutAJobWhoseStepEndedShort(t *testing.T) {
	cases := []struct {
		name    string
		first   string
		state   job.State
		errs    []string
		asked   bool
		partial bool
	}{
		{
			name:    "finished",
			first:   "ok",
			state:   job.TimedOut,
			errs:    []string{"first (checking) ended short: the active scan reached its limit"},
			asked:   true,
			partial: true,
		},
		{name: "failed", first: "fail", state: job.Failed, errs: []string{"first (checking) exited with code 1"}},
		{
			name:    "ran out of its share",
			first:   "wait",
			state:   job.TimedOut,
			errs:    []string{"first (checking) ran out of its share of the job's time"},
			partial: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			a := &fakeAdapter{steps: []fakeStep{
				{name: "first", mode: tc.first, share: 0.5, phase: "checking", short: "the active scan reached its limit"},
				{name: "second", mode: "ok", share: 1},
			}}
			h.start(a)
			// 10 s gives the wait step 5 s before the runner stops it at its
			// share, and the others far more than they take.
			h.submit(10 * time.Second)

			s := h.finished()
			for _, e := range tc.errs {
				wantState(t, s, tc.state, e)
			}
			if !tc.asked && strings.Contains(s.Error, "ended short") {
				t.Fatalf("status error = %q, want no step ended short", s.Error)
			}
			wantCalls(t, a, "first", "second")
			if tc.asked != (len(a.shortAsked) == 1) {
				t.Fatalf("Short was called %d times, want it called once: %v", len(a.shortAsked), tc.asked)
			}
			if tc.asked && !slices.Contains(a.shortAsked[0].files, outFile) {
				t.Fatalf("work/ held %q when Short was called, want what the step's tool left there", a.shortAsked[0].files)
			}
			want := toolFindings()
			if tc.partial {
				want = partial(want)
			}
			if got := h.findings(); !reflect.DeepEqual(got, want) {
				t.Fatalf("findings = %+v, want %+v", got, want)
			}
		})
	}
}

// A step that fails adds its error, and the steps after it still run, since
// they may still find something. The job then fails with every step's error,
// which names the step's tool and its phase where it has one, so two steps of
// one tool are told apart.
func TestRunnerRunsLaterStepsAfterAFailedStep(t *testing.T) {
	cases := []struct {
		name          string
		first, second string
		errs          []string
	}{
		{"exits 1", "fail", "ok", []string{"first (checking) exited with code 1"}},
		{"cannot start", "missing", "ok", []string{"start first (checking): "}},
		{"cannot be prepared", "unprepared", "ok", []string{"prepare first (checking): no plan for the step"}},
		{"both fail", "fail", "fail", []string{"first (checking) exited with code 1", "second exited with code 1"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			a := &fakeAdapter{steps: []fakeStep{
				{name: "first", mode: tc.first, share: 0.5, phase: "checking"},
				{name: "second", mode: tc.second, share: 1},
			}}
			h.start(a)
			h.submit(time.Minute)

			s := h.finished()
			for _, e := range tc.errs {
				wantState(t, s, job.Failed, e)
			}
			wantCalls(t, a, "first", "second")
			if got := h.findings(); !reflect.DeepEqual(got, toolFindings()) {
				t.Fatalf("findings = %+v, want %+v, none partial", got, toolFindings())
			}
		})
	}
}

func TestRunnerSkipsAStepWithNoCommand(t *testing.T) {
	h := newHarness(t)
	a := &fakeAdapter{steps: []fakeStep{
		{name: "first", mode: "skip", share: 0.5},
		{name: "second", mode: "ok", share: 1},
	}}
	h.start(a)
	h.submit(time.Minute)

	wantState(t, h.finished(), job.Completed, "")
	wantCalls(t, a, "first", "second")
	if got := h.findings(); !reflect.DeepEqual(got, toolFindings()) {
		t.Fatalf("findings = %+v, want %+v", got, toolFindings())
	}
}

func TestRunnerCancelRunsNoFurtherStep(t *testing.T) {
	h := newHarness(t)
	a := &fakeAdapter{steps: []fakeStep{
		{name: "first", mode: "wait", share: 0.5},
		{name: "second", mode: "ok", share: 1},
	}}
	h.start(a)
	h.submit(time.Minute)
	h.phase("waiting")
	if err := h.d.Cancel(); err != nil {
		t.Fatalf("Cancel: %v", err)
	}

	wantState(t, h.finished(), job.Cancelled, "")
	wantCalls(t, a, "first")
	if got, want := h.findings(), partial(toolFindings()); !reflect.DeepEqual(got, want) {
		t.Fatalf("findings = %+v, want %+v", got, want)
	}
}

// A stop that lands between two steps runs no further step. The first step
// gives no command, so no tool runs that could notice the stop, and only the
// check before the next step can.
func TestRunnerStopsBetweenSteps(t *testing.T) {
	// steps returns a first step that runs stop in its Command, then one
	// that would run the tool.
	steps := func(stop func()) []fakeStep {
		return []fakeStep{
			{name: "first", mode: "skip", share: 0.5, before: stop},
			{name: "second", mode: "ok", share: 1},
		}
	}
	t.Run("cancel", func(t *testing.T) {
		h := newHarness(t)
		a := &fakeAdapter{steps: steps(func() {
			if err := h.d.Cancel(); err != nil {
				t.Errorf("Cancel: %v", err)
			}
		})}
		h.start(a)
		h.submit(time.Minute)

		wantState(t, h.finished(), job.Cancelled, "")
		wantCalls(t, a, "first")
	})
	t.Run("abandonment", func(t *testing.T) {
		h := newHarness(t)
		a := &fakeAdapter{steps: steps(func() {
			if err := os.Remove(filepath.Join(h.dir, job.JobFile)); err != nil {
				t.Errorf("remove job.json: %v", err)
			}
		})}
		h.start(a)
		h.submit(time.Minute)

		h.waitLog(abandonedMsg)
		if err := h.stop(); err != nil {
			t.Fatalf("Run: %v", err)
		}
		wantCalls(t, a, "first")
		if s, ok, err := h.d.Status(); err != nil || !ok || s.State != job.Running {
			t.Fatalf("Status() = %+v, ok %v, %v, want the job's running status, never a final one", s, ok, err)
		}
	})
}

func TestRunnerDeadlineInTheLastStepTimesOut(t *testing.T) {
	h := newHarness(t)
	a := &fakeAdapter{steps: []fakeStep{
		{name: "first", mode: "ok", share: 0.5},
		{name: "second", mode: "wait", share: 1},
	}}
	h.start(a)
	h.submit(3 * time.Second)

	wantState(t, h.finished(), job.TimedOut, "")
	wantCalls(t, a, "first", "second")
	if got, want := h.findings(), partial(toolFindings()); !reflect.DeepEqual(got, want) {
		t.Fatalf("findings = %+v, want %+v", got, want)
	}
}

func TestRunnerFailsAJobWithBadSteps(t *testing.T) {
	for name, tc := range map[string]struct {
		steps []fakeStep
		err   string
	}{
		"no steps":       {[]fakeStep{}, "the adapter gave no step"},
		"share 0":        {[]fakeStep{{name: "fake", mode: "complete", share: 0}}, "step fake has a share of 0, outside (0, 1]"},
		"share 1.5":      {[]fakeStep{{name: "fake", mode: "complete", share: 1.5}}, "step fake has a share of 1.5, outside (0, 1]"},
		"share NaN":      {[]fakeStep{{name: "fake", mode: "complete", share: math.NaN()}}, "step fake has a share of NaN, outside (0, 1]"},
		"last share 0.5": {[]fakeStep{{name: "first", mode: "complete", share: 0.5}, {name: "second", mode: "complete", share: 0.5}}, "the last step, second, has a share of 0.5, below 1"},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			a := &fakeAdapter{steps: tc.steps}
			h.start(a)
			h.submit(time.Minute)

			wantState(t, h.finished(), job.Failed, tc.err)
			if len(a.calls) != 0 {
				t.Fatalf("Command was called %d times for steps the runner refuses", len(a.calls))
			}
			if got := h.findings(); len(got) != 0 {
				t.Fatalf("findings = %+v, want none", got)
			}
			h.wantLeft(job.FindingsFile, job.StatusFile)
		})
	}
}

// The adapter's error quotes the session, as a parse error that quotes the
// tool's output can, and status.json and the log must not carry it.
func TestRunnerFindingsError(t *testing.T) {
	broken := errors.New("report is truncated after Cookie: " + secret)
	cases := []struct {
		name   string
		mode   string
		cancel bool
		state  job.State
	}{
		{"fails a completed run", "complete", false, job.Failed},
		{"keeps a cancelled run cancelled", "wait", true, job.Cancelled},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			h.start(&fakeAdapter{mode: tc.mode, findingsErr: broken})
			h.submit(time.Minute)
			if tc.cancel {
				h.phase("waiting")
				if err := h.d.Cancel(); err != nil {
					t.Fatalf("Cancel: %v", err)
				}
			}
			s := h.finished()
			wantState(t, s, tc.state, "report is truncated after Cookie: [redacted]")
			if strings.Contains(s.Error, secret) || strings.Contains(h.log.String(), secret) {
				t.Fatalf("the session reached the status error %q or the log", s.Error)
			}
			if got := h.findings(); len(got) != 0 {
				t.Fatalf("findings = %+v, want none", got)
			}
		})
	}
}

// seen is what the fake adapter reports it saw of the site.
func seen() job.Observations {
	return job.Observations{
		Answers:      &job.Answers{Total: 40, Blocked: 3},
		Certificates: []job.Certificate{{Host: "site.example", Port: 443, SHA256: strings.Repeat("0f", 32)}},
	}
}

// An adapter that observes the site reports it once, on the job's final
// status alone: after the findings, within a deadline of its own, while
// work/ still holds what the tool left there. A job the runner stopped still
// reports what its tool saw until then.
func TestRunnerPutsObservationsOnTheFinalStatus(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mode   string
		cancel bool
		state  job.State
	}{
		{"completed", "complete", false, job.Completed},
		{"cancelled", "wait", true, job.Cancelled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			a := &fakeAdapter{mode: tc.mode, observed: seen()}
			h.start(a)
			h.submit(time.Minute)
			if tc.cancel {
				if running := h.phase("waiting"); running.Observed != nil {
					t.Fatalf("running status = %+v, want no observations before the job ends", running)
				}
				if err := h.d.Cancel(); err != nil {
					t.Fatalf("Cancel: %v", err)
				}
			}

			s := h.finished()
			wantState(t, s, tc.state, "")
			if s.Observed == nil || !reflect.DeepEqual(*s.Observed, seen()) {
				t.Fatalf("final status observed %+v, want %+v", s.Observed, seen())
			}
			if a.observeCalls != 1 || a.findingsBeforeObserve != 1 || !a.observeHasDeadline {
				t.Fatalf("Observe called %d times, after %d Findings calls, with a deadline: %v, want once, after the one, with one",
					a.observeCalls, a.findingsBeforeObserve, a.observeHasDeadline)
			}
			if !slices.Contains(a.observeFiles, outFile) {
				t.Fatalf("work/ held %q when Observe was called, want what the tool left there", a.observeFiles)
			}
		})
	}
}

// An adapter that is no Observer leaves the final status without
// observations, and status.json without the key.
func TestRunnerWithoutObserverWritesNone(t *testing.T) {
	h := newHarness(t)
	a := &fakeAdapter{mode: "complete", observed: seen()}
	// The wrapper passes on Adapter's methods alone, so it is no Observer.
	h.start(struct{ runner.Adapter }{a})
	h.submit(time.Minute)

	s := h.finished()
	wantState(t, s, job.Completed, "")
	if s.Observed != nil || a.observeCalls != 0 {
		t.Fatalf("final status observed %+v from %d Observe calls, want none", s.Observed, a.observeCalls)
	}
	raw, err := os.ReadFile(filepath.Join(h.dir, job.StatusFile))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), `"observed"`) {
		t.Fatalf("status.json = %s, want no observed key", raw)
	}
}

// A failure to read what the tool saw leaves the final status without
// observations, and the run's state, error and findings as they were. The
// warning names the failure with the session taken out, since an adapter's
// error can quote the tool's output.
func TestRunnerObserveFailureLeavesTheRunAlone(t *testing.T) {
	h := newHarness(t)
	a := &fakeAdapter{
		mode:       "complete",
		observed:   seen(),
		observeErr: errors.New("results cut off after Cookie: " + secret),
	}
	h.start(a)
	h.submit(time.Minute)

	s := h.finished()
	wantState(t, s, job.Completed, "")
	if s.Observed != nil || a.observeCalls != 1 {
		t.Fatalf("final status observed %+v from %d Observe calls, want none from one", s.Observed, a.observeCalls)
	}
	if got := h.findings(); !reflect.DeepEqual(got, toolFindings()) {
		t.Fatalf("findings = %+v, want %+v", got, toolFindings())
	}
	log := h.log.String()
	if !strings.Contains(log, `"level":"WARN","msg":"cannot read what the tool saw, leaving the status without it"`) ||
		!strings.Contains(log, "results cut off after Cookie: [redacted]") || strings.Contains(log, secret) {
		t.Fatalf("the log does not warn of the failure with the session redacted:\n%s", log)
	}
}

func TestRunnerRecoversAfterRestart(t *testing.T) {
	cases := []struct {
		name   string
		status *job.Status
		// kept is true when the status found must stay as it was.
		kept bool
	}{
		{"no status", nil, false},
		{"running", &job.Status{JobID: "7-fake", State: job.Running, Version: "old"}, false},
		{"another job's final status", &job.Status{JobID: "6-fake", State: job.Completed, Version: "old"}, false},
		{"its own final status", &job.Status{JobID: "7-fake", State: job.Completed, Version: "old"}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			h.submit(time.Minute)
			if tc.status != nil {
				if err := h.d.WriteStatus(*tc.status); err != nil {
					t.Fatalf("WriteStatus: %v", err)
				}
			}
			work, err := h.d.Work()
			if err != nil {
				t.Fatalf("Work: %v", err)
			}
			if err := os.WriteFile(filepath.Join(work, "report.json"), []byte("{}"), 0o600); err != nil {
				t.Fatal(err)
			}

			h.start(&fakeAdapter{mode: "complete"})
			h.waitStatus("restart", func(job.Status) bool {
				_, ok, err := h.d.Job()
				return err == nil && !ok
			})
			if err := h.stop(); err != nil {
				t.Fatalf("Run: %v", err)
			}

			s, ok, err := h.d.Status()
			if err != nil || !ok {
				t.Fatalf("Status() = ok %v, %v", ok, err)
			}
			if tc.kept {
				if s != *tc.status {
					t.Fatalf("status = %+v, want it kept as %+v", s, *tc.status)
				}
			} else if s.JobID != "7-fake" || s.State != job.Failed || s.Error != "runner restarted" || s.Version != "" {
				// The runner settles the job before it asks the tool for its
				// version, so the status names none.
				t.Fatalf("status = %+v, want job 7-fake failed with runner restarted and no version", s)
			}
			h.wantLeft(job.StatusFile)
		})
	}
}

// The container reports healthy before the tool answers for its version,
// which takes ZAP about 20 s, and the server may hand over a job meanwhile.
// That job is a new one, never one an earlier runner left.
func TestRunnerRunsAJobSubmittedWhileItAsksTheVersion(t *testing.T) {
	h := newHarness(t)
	a := &fakeAdapter{mode: "complete", versionAsked: make(chan struct{}), versionAnswer: make(chan struct{})}
	h.launch(a)
	select {
	case <-a.versionAsked:
	case <-time.After(10 * time.Second):
		t.Fatal("the runner did not ask for the version within 10s")
	}
	h.submit(time.Minute)
	close(a.versionAnswer)

	wantState(t, h.finished(), job.Completed, "")
	if got := h.findings(); !reflect.DeepEqual(got, toolFindings()) {
		t.Fatalf("findings = %+v, want %+v", got, toolFindings())
	}
}

func TestRunnerReturnsTheVersionError(t *testing.T) {
	broken := errors.New("no such tool")
	r := &runner.Runner{
		Dir:       job.NewDir(t.TempDir()),
		Adapter:   &fakeAdapter{mode: "complete", versionErr: broken},
		Poll:      10 * time.Millisecond,
		Heartbeat: 20 * time.Millisecond,
		StopGrace: stopGrace,
		Logger:    slog.New(slog.DiscardHandler),
	}
	if err := r.Run(t.Context()); !errors.Is(err, broken) {
		t.Fatalf("Run = %v, want the version error", err)
	}
}

func TestReadLinesCutsLongLines(t *testing.T) {
	long := strings.Repeat("a", 200<<10)
	var got []string
	err := runner.ReadLines(strings.NewReader(long+"\nphase:x\r\n\nlast"), func(line string) {
		got = append(got, line)
	})
	if err != nil {
		t.Fatalf("ReadLines: %v", err)
	}
	want := []string{long[:64<<10], "phase:x", "", "last"}
	if !slices.Equal(got, want) {
		t.Fatalf("lines of lengths %d, want %d", lengths(got), lengths(want))
	}
}

func lengths(lines []string) []int {
	n := make([]int, 0, len(lines))
	for _, l := range lines {
		n = append(n, len(l))
	}
	return n
}

// nextJob is the job the server submits after it gave up on sampleJob's.
func nextJob() job.Job {
	j := sampleJob(time.Minute)
	j.ID, j.ScanID = "8-fake", 8
	return j
}

// wantNextJobCompleted waits for nextJob's final status and checks that it
// completed with the tool's findings.
func (h *harness) wantNextJobCompleted() {
	h.t.Helper()
	s := h.finished()
	if s.JobID != "8-fake" || s.State != job.Completed || s.Error != "" {
		h.t.Fatalf("status = %+v, want job 8-fake completed", s)
	}
	if got := h.findings(); !reflect.DeepEqual(got, toolFindings()) {
		h.t.Fatalf("findings = %+v, want %+v", got, toolFindings())
	}
	h.wantLeft(job.FindingsFile, job.StatusFile)
	if n := strings.Count(h.log.String(), `"msg":"job ended"`); n != 1 {
		h.t.Fatalf("the runner ended %d jobs, want only 8-fake:\n%s", n, h.log)
	}
}

const abandonedMsg = `"msg":"job abandoned by the server","job_id":"7-fake"`

// The server abandons a job by clearing the directory, as it does when it
// restarts.
func TestRunnerAbandonedJob(t *testing.T) {
	h := newHarness(t)
	h.start(&fakeAdapter{mode: "wait", byJob: map[string]string{"8-fake": "complete"}})
	h.submit(time.Minute)
	h.phase("waiting")

	// Only job.json goes, so what the runner leaves behind is its own doing.
	if err := os.Remove(filepath.Join(h.dir, job.JobFile)); err != nil {
		t.Fatal(err)
	}
	h.waitLog(abandonedMsg)
	if _, err := h.d.Findings(); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("Findings() = %v, want no findings.json for the abandoned job", err)
	}
	if s, ok, err := h.d.Status(); err != nil || !ok || s.JobID != "7-fake" || s.State != job.Running {
		t.Fatalf("Status() = %+v, ok %v, %v, want the old job's last running status, never a final one", s, ok, err)
	}
	if _, err := os.Stat(filepath.Join(h.dir, job.WorkDir)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("work/ after the abandonment: %v, want it removed", err)
	}

	if err := h.d.Submit(nextJob()); err != nil {
		t.Fatalf("Submit: %v", err)
	}
	h.wantNextJobCompleted()
}

// replaceJob puts nextJob in job.json's place in one rename, as a server
// that cleared the directory and submitted again looks to a runner that
// missed the moment between.
func (h *harness) replaceJob() {
	h.t.Helper()
	b, err := json.Marshal(nextJob())
	if err != nil {
		h.t.Fatal(err)
	}
	tmp := filepath.Join(h.dir, "replacement.tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		h.t.Fatal(err)
	}
	if err := os.Rename(tmp, filepath.Join(h.dir, job.JobFile)); err != nil {
		h.t.Fatal(err)
	}
}

// The server can also put a new job in the place of one it gave up on before
// the runner notices that the old one went. The new job's tool refuses to
// start in a work/ the old one left behind.
func TestRunnerReplacedJob(t *testing.T) {
	h := newHarness(t)
	h.start(&fakeAdapter{mode: "wait", byJob: map[string]string{"8-fake": "complete"}})
	h.submit(time.Minute)
	h.phase("waiting")

	h.replaceJob()
	h.waitLog(abandonedMsg)
	h.wantNextJobCompleted()
}

// A job abandoned after its tool exited, while its findings are read, must
// write nothing into the next job's directory and leave the next job's
// job.json alone.
func TestRunnerAbandonedWhileReadingFindings(t *testing.T) {
	h := newHarness(t)
	reading := make(chan struct{})
	release := make(chan struct{})
	h.start(&fakeAdapter{mode: "complete", beforeFindings: func(j job.Job) {
		if j.ID == "7-fake" {
			close(reading)
			<-release
		}
	}})
	h.submit(time.Minute)

	select {
	case <-reading:
	case <-time.After(10 * time.Second):
		t.Fatal("the runner did not read the findings within 10s")
	}
	h.replaceJob()
	close(release)
	h.waitLog(abandonedMsg)
	h.wantNextJobCompleted()
}

// A tool's findings quote what the site sent back, which can echo the
// session: whole, one cookie of it, or escaped as a URL or as HTML. Every
// string of every finding loses all of those before findings.json is
// written. A cookie's name and a piece under 4 bytes stay.
func TestRunnerRedactsTheSessionFromFindings(t *testing.T) {
	const (
		cookie = "sid=Ab+c/d&e<f>g; theme=dark-mode; lang=abc"
		piece  = "Ab+c/d&e<f>g"
	)
	h := newHarness(t)
	h.start(&fakeAdapter{mode: "complete", found: func(job.Job) []finding.Finding {
		return []finding.Finding{{
			Scanner:     "fake",
			RuleID:      "echo",
			Host:        "site.example",
			Title:       "Session echoed",
			Severity:    finding.Low,
			Description: cookie,
			Solution:    "the theme is dark-mode and the lang is abc",
			References:  []string{"https://site.example/?c=" + url.QueryEscape(cookie)},
			Locations: []finding.Location{{
				URL:      "https://site.example/search?q=" + url.QueryEscape(piece),
				Param:    html.EscapeString(piece),
				Evidence: "Set-Cookie: sid=" + piece + "<br>" + url.PathEscape(piece),
			}},
		}}
	}})
	j := sampleJob(time.Minute)
	j.Headers = job.Headers{{Name: "Cookie", Value: cookie}}
	if err := h.d.Submit(j); err != nil {
		t.Fatalf("Submit: %v", err)
	}
	wantState(t, h.finished(), job.Completed, "")

	want := []finding.Finding{{
		Scanner:     "fake",
		RuleID:      "echo",
		Host:        "site.example",
		Title:       "Session echoed",
		Severity:    finding.Low,
		Description: "[redacted]",
		Solution:    "the theme is [redacted] and the lang is abc",
		References:  []string{"https://site.example/?c=[redacted]"},
		Locations: []finding.Location{{
			URL:      "https://site.example/search?q=[redacted]",
			Param:    "[redacted]",
			Evidence: "Set-Cookie: sid=[redacted]<br>[redacted]",
		}},
	}}
	if got := h.findings(); !reflect.DeepEqual(got, want) {
		t.Fatalf("findings = %+v, want %+v", got, want)
	}
}

// The pieces of a session a tool may echo on their own: each cookie's value
// and the credentials after an auth scheme, each also URL- and HTML-escaped.
// Cookie names and schemes stay, and so does a piece under 4 bytes, which
// would match too much else.
func TestRedactorCoversTheSessionsPieces(t *testing.T) {
	r := runner.Redactor(job.Headers{
		{Name: "Cookie", Value: "lang=abc; sid=s3cr3t-value; quoted=\"q-v4lue\""},
		{Name: "Authorization", Value: "Bearer t0ken-abcdef"},
		{Name: "proxy-authorization", Value: "Basic dXNlcjpwYXNz"},
		{Name: "X-Api-Key", Value: "k3y & more"},
	})
	for in, want := range map[string]string{
		"Bearer is the scheme, and t0ken-abcdef the token":                   "Bearer is the scheme, and [redacted] the token",
		"Authorization: Bearer t0ken-abcdef":                                 "Authorization: [redacted]",
		"sid=s3cr3t-value, lang=abc":                                         "sid=[redacted], lang=abc",
		"quoted q-v4lue":                                                     "quoted [redacted]",
		"user dXNlcjpwYXNz":                                                  "user [redacted]",
		"key k3y+%26+more or k3y%20&%20more or k3y &amp; more or k3y & more": "key [redacted] or [redacted] or [redacted] or [redacted]",
		"Cookie lang Basic":                                                  "Cookie lang Basic",
	} {
		if got := r.Replace(in); got != want {
			t.Errorf("Replace(%q) = %q, want %q", in, got, want)
		}
	}
}

// A session value holding ", \, <, >, & and a comma, and the two forms JSON
// writes it in inside a string: encoding/json's default, which also escapes
// <, > and & for HTML, and without those escapes.
const (
	jsonSession   = `sid=a"b\c<d>e&f,g`
	jsonEscaped   = `sid=a\"b\\c\u003cd\u003ee\u0026f,g`
	jsonUnescaped = `sid=a\"b\\c<d>e&f,g`
)

// A tool that prints JSON, as katana does, echoes the session escaped as JSON
// writes it. The redactor covers both forms, of the whole value and of a
// cookie's value alone.
func TestRedactorCoversTheJSONForms(t *testing.T) {
	r := runner.Redactor(job.Headers{{Name: "Cookie", Value: jsonSession}})
	for in, want := range map[string]string{
		`{"Cookie":"` + jsonEscaped + `"}`:         `{"Cookie":"[redacted]"}`,
		`{"Cookie":"` + jsonUnescaped + `"}`:       `{"Cookie":"[redacted]"}`,
		`{"sid":"a\"b\\c\u003cd\u003ee\u0026f,g"}`: `{"sid":"[redacted]"}`,
		`{"sid":"a\"b\\c<d>e&f,g"}`:                `{"sid":"[redacted]"}`,
	} {
		if got := r.Replace(in); got != want {
			t.Errorf("Replace(%q) = %q, want %q", in, got, want)
		}
	}
}

// toolLines returns the line of each tool output record in log, which the
// runner writes as JSON.
func toolLines(t *testing.T, log string) []string {
	t.Helper()
	var lines []string
	for record := range strings.Lines(log) {
		var r struct {
			Msg  string `json:"msg"`
			Line string `json:"line"`
		}
		if err := json.Unmarshal([]byte(record), &r); err != nil {
			t.Fatalf("a log record is not JSON: %q", record)
		}
		if r.Msg == "tool output" {
			lines = append(lines, r.Line)
		}
	}
	return lines
}

// wantNoJSONForm fails t when s holds the session or a piece of it, as it
// stands or in either of its JSON forms.
func wantNoJSONForm(t *testing.T, where, s string) {
	t.Helper()
	for _, form := range []string{jsonSession, jsonEscaped, jsonUnescaped, `a"b`, `a\"b`, `\u003cd`, `<d>e&f`} {
		if strings.Contains(s, form) {
			t.Errorf("%s holds %q: %q", where, form, s)
		}
	}
}

// A session that holds ", \, <, >, & and a comma reaches no log line, status
// error or finding in either of its JSON forms.
func TestRunnerRedactsTheSessionsJSONForms(t *testing.T) {
	t.Run("log and findings", func(t *testing.T) {
		h := newHarness(t)
		h.start(&fakeAdapter{mode: "json", found: func(job.Job) []finding.Finding {
			return []finding.Finding{{
				Scanner:     "fake",
				RuleID:      "echo",
				Host:        "site.example",
				Title:       "Session echoed",
				Severity:    finding.Low,
				Description: `{"Cookie":"` + jsonEscaped + `"}`,
				Locations:   []finding.Location{{URL: "https://site.example/", Evidence: `{"Cookie":"` + jsonUnescaped + `"}`}},
			}}
		}})
		j := sampleJob(time.Minute)
		j.Headers = job.Headers{{Name: "Cookie", Value: jsonSession}}
		if err := h.d.Submit(j); err != nil {
			t.Fatalf("Submit: %v", err)
		}
		wantState(t, h.finished(), job.Completed, "")
		lines := toolLines(t, h.log.String())
		if want := []string{`{"Cookie":"[redacted]"}`, `{"Cookie":"[redacted]"}`}; !slices.Equal(lines, want) {
			t.Errorf("the tool's output logged as %q, want %q", lines, want)
		}
		wantNoJSONForm(t, "the log", h.log.String())
		found := h.findings()
		if len(found) != 1 || found[0].Description != `{"Cookie":"[redacted]"}` || found[0].Locations[0].Evidence != `{"Cookie":"[redacted]"}` {
			t.Errorf("findings = %+v, want the session redacted in both forms", found)
		}
	})
	t.Run("status error", func(t *testing.T) {
		h := newHarness(t)
		h.start(&fakeAdapter{mode: "complete", findingsErr: errors.New(`cannot read {"Cookie":"` + jsonEscaped + `"} or {"Cookie":"` + jsonUnescaped + `"}`)})
		j := sampleJob(time.Minute)
		j.Headers = job.Headers{{Name: "Cookie", Value: jsonSession}}
		if err := h.d.Submit(j); err != nil {
			t.Fatalf("Submit: %v", err)
		}
		s := h.finished()
		wantState(t, s, job.Failed, `cannot read {"Cookie":"[redacted]"} or {"Cookie":"[redacted]"}`)
		wantNoJSONForm(t, "the status error", s.Error)
		wantNoJSONForm(t, "the log", h.log.String())
	})
}

// fillStrings sets every string, and every string in a slice of strings, of
// the struct v points to, to s.
func fillStrings(v reflect.Value, s string) {
	for _, f := range v.Fields() {
		switch {
		case f.Kind() == reflect.String:
			f.SetString(s)
		case f.Kind() == reflect.Slice && f.Type().Elem().Kind() == reflect.String:
			f.Set(reflect.ValueOf([]string{s}))
		}
	}
}

// Every string a finding carries, those of its locations included, loses the
// session, but for the ones its adapter alone sets, which runner.AdapterFields
// names and which stay as they are. A field added to either type later is
// redacted, listed, or fails here.
func TestRedactFindingsCoversEveryString(t *testing.T) {
	const echoed = "x " + secret + " x"
	var f finding.Finding
	var l finding.Location
	fillStrings(reflect.ValueOf(&f).Elem(), echoed)
	fillStrings(reflect.ValueOf(&l).Elem(), echoed)
	f.Severity = finding.Low
	f.Locations = []finding.Location{l}
	found := []finding.Finding{f}
	runner.RedactFindings(found, runner.Redactor(job.Headers{{Name: "Cookie", Value: secret}}))
	check := func(v reflect.Value) {
		for field, value := range v.Fields() {
			var got []string
			switch {
			case value.Kind() == reflect.String:
				got = []string{value.String()}
			case value.Kind() == reflect.Slice && value.Type().Elem().Kind() == reflect.String:
				got = value.Interface().([]string)
			default:
				continue
			}
			want := "x [redacted] x"
			if slices.Contains(runner.AdapterFields, field.Name) {
				want = echoed
			}
			for _, s := range got {
				if s != want {
					t.Errorf("%s.%s = %q, want %q", v.Type().Name(), field.Name, s, want)
				}
			}
		}
	}
	check(reflect.ValueOf(found[0]))
	check(reflect.ValueOf(found[0].Locations[0]))
}

// A value under 4 bytes would match all over a finding: X-Tenant: 1 would
// turn the rule 10038-1 into [redacted]0038-[redacted]. Such values are left
// alone everywhere, and a longer one is still redacted everywhere.
func TestRunnerLeavesShortSessionValuesAlone(t *testing.T) {
	h := newHarness(t)
	h.start(&fakeAdapter{mode: "complete", found: func(job.Job) []finding.Finding {
		return []finding.Finding{{
			Scanner:     "fake",
			RuleID:      "10038-1",
			Host:        "site.example",
			Title:       "Content Security Policy (CSP) Header Not Set",
			Severity:    finding.Medium,
			Confidence:  "medium",
			Description: "the page in en for tenant 1 echoed s3cr3t-value",
			Locations:   []finding.Location{{URL: "https://site.example/en/page?id=1", Method: "GET", Evidence: "sid=s3cr3t-value"}},
		}}
	}})
	j := sampleJob(time.Minute)
	j.Headers = job.Headers{
		{Name: "Cookie", Value: "sid=s3cr3t-value; theme=dark"},
		{Name: "X-Tenant", Value: "1"},
		{Name: "Accept-Language", Value: "en"},
	}
	if err := h.d.Submit(j); err != nil {
		t.Fatalf("Submit: %v", err)
	}
	wantState(t, h.finished(), job.Completed, "")

	want := []finding.Finding{{
		Scanner:     "fake",
		RuleID:      "10038-1",
		Host:        "site.example",
		Title:       "Content Security Policy (CSP) Header Not Set",
		Severity:    finding.Medium,
		Confidence:  "medium",
		Description: "the page in en for tenant 1 echoed [redacted]",
		Locations:   []finding.Location{{URL: "https://site.example/en/page?id=1", Method: "GET", Evidence: "sid=[redacted]"}},
	}}
	if got := h.findings(); !reflect.DeepEqual(got, want) {
		t.Fatalf("findings = %+v, want %+v", got, want)
	}
	if !strings.Contains(h.log.String(), "sent Cookie: [redacted]") || strings.Contains(h.log.String(), "s3cr3t") {
		t.Fatalf("the debug log does not hold the tool's output with the cookie redacted:\n%s", h.log)
	}
}

func TestRedactorPrefersTheLongerValue(t *testing.T) {
	r := runner.Redactor(job.Headers{{Name: "X-A", Value: "t0ke"}, {Name: "Cookie", Value: "t0ke-and-more"}})
	if got, want := r.Replace("sent t0ke-and-more and t0ke"), "sent [redacted] and [redacted]"; got != want {
		t.Fatalf("Replace = %q, want %q", got, want)
	}
}
