package runner_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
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

// fakeAdapter starts the fake tool in mode. A missing out.json means no
// findings.
type fakeAdapter struct {
	mode        string
	findingsErr error
	versionErr  error
}

func (a *fakeAdapter) Command(_ context.Context, j job.Job, work string) (*exec.Cmd, error) {
	exe := "/nonexistent/fake-tool"
	if a.mode != "missing" {
		var err error
		if exe, err = os.Executable(); err != nil {
			return nil, err
		}
	}
	cmd := exec.Command(exe)
	cmd.Dir = work
	// A race-enabled binary sleeps a second before a clean exit, longer than
	// the tests' stopGrace, which would turn every graceful stop into a kill.
	cmd.Env = append(os.Environ(), toolEnv+"="+a.mode, echoEnv+"="+j.Headers[0].Value, "GORACE=atexit_sleep_ms=0")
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

func (a *fakeAdapter) Findings(_ context.Context, _ job.Job, work string) ([]finding.Finding, error) {
	if a.findingsErr != nil {
		return nil, a.findingsErr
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
	// Run logs its start once it has settled what an earlier runner left,
	// so a job submitted after it is a new one.
	for deadline := time.Now().Add(10 * time.Second); !strings.Contains(h.log.String(), `"msg":"runner started"`); {
		if time.Now().After(deadline) {
			h.t.Fatalf("the runner did not start within 10s")
		}
		time.Sleep(5 * time.Millisecond)
	}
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

func (h *harness) submit(deadline time.Duration) {
	h.t.Helper()
	if err := h.d.Submit(sampleJob(deadline)); err != nil {
		h.t.Fatalf("Submit: %v", err)
	}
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
	h.start(&fakeAdapter{mode: "complete"})
	h.submit(time.Minute)

	wantState(t, h.finished(), job.Completed, "")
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
	if got := h.findings(); !reflect.DeepEqual(got, toolFindings()) {
		t.Fatalf("findings = %+v, want %+v", got, toolFindings())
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

func TestRunnerFindingsError(t *testing.T) {
	broken := errors.New("report is truncated")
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
			wantState(t, h.finished(), tc.state, broken.Error())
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
			} else {
				wantState(t, s, job.Failed, "runner restarted")
			}
			h.wantLeft(job.StatusFile)
		})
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
