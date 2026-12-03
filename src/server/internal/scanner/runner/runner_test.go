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
	case "fail":
		writeOut()
		fmt.Fprintln(os.Stderr, "something broke")
		return 3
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

// fakeAdapter starts the fake tool in mode, or in the mode byJob names for
// the job's id. A missing out.json means no findings. beforeFindings, when
// set, runs at the start of every Findings call. The runner calls one method
// at a time, and the test reads what Command and Findings record only after
// the runner stopped.
type fakeAdapter struct {
	mode           string
	byJob          map[string]string
	findingsErr    error
	versionErr     error
	beforeFindings func(job.Job)
	// versionAsked, when set, is closed when Version is called, which then
	// answers once versionAnswer is closed.
	versionAsked  chan struct{}
	versionAnswer chan struct{}
	// found, when set, gives the findings in place of the tool's.
	found func(job.Job) []finding.Finding

	commandDeadline     time.Time
	findingsHasDeadline bool
}

func (a *fakeAdapter) Command(ctx context.Context, j job.Job, work string) (*exec.Cmd, error) {
	a.commandDeadline, _ = ctx.Deadline()
	mode := a.mode
	if m, ok := a.byJob[j.ID]; ok {
		mode = m
	}
	exe := "/nonexistent/fake-tool"
	if mode != "missing" {
		var err error
		if exe, err = os.Executable(); err != nil {
			return nil, err
		}
	}
	cmd := exec.Command(exe)
	cmd.Dir = work
	// A race-enabled binary sleeps a second before a clean exit, longer than
	// the tests' stopGrace, which would turn every graceful stop into a kill.
	cmd.Env = append(os.Environ(), toolEnv+"="+mode, echoEnv+"="+j.Headers[0].Value, "GORACE=atexit_sleep_ms=0")
	return cmd, nil
}

func (*fakeAdapter) Progress(line string) string {
	phase, ok := strings.CutPrefix(line, "phase:")
	if !ok {
		return ""
	}
	return phase
}

func (*fakeAdapter) ExitOK(code int) bool { return code == 0 }

func (a *fakeAdapter) Findings(ctx context.Context, j job.Job, work string) ([]finding.Finding, error) {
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
	if !a.commandDeadline.Equal(j.Deadline) || !a.findingsHasDeadline {
		t.Fatalf("Command's deadline = %v, want the job's %v, and Findings had a deadline: %v", a.commandDeadline, j.Deadline, a.findingsHasDeadline)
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

	wantState(t, h.finished(), job.Failed, "code 3")
	if got := h.findings(); !reflect.DeepEqual(got, toolFindings()) {
		t.Fatalf("findings = %+v, want those the tool wrote, %+v", got, toolFindings())
	}
	h.wantLeft(job.FindingsFile, job.StatusFile)
}

func TestRunnerFailsAToolThatCannotStart(t *testing.T) {
	h := newHarness(t)
	h.start(&fakeAdapter{mode: "missing"})
	h.submit(time.Minute)

	wantState(t, h.finished(), job.Failed, "start the tool")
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
			if !a.commandDeadline.IsZero() {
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
