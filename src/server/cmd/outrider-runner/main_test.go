package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"outrider/internal/finding"
	"outrider/internal/scanner/job"
	"outrider/internal/scanner/runner"
)

func env(vars map[string]string) func(string) string {
	return func(key string) string { return vars[key] }
}

// fakeAdapter answers Check with checkErr. The runner loop never runs in
// these tests, so the tool itself is never started.
type fakeAdapter struct {
	checkErr error
}

func (*fakeAdapter) Command(context.Context, job.Job, string) (*exec.Cmd, error) {
	return nil, errors.New("not started in these tests")
}
func (*fakeAdapter) Progress(string) string { return "" }
func (*fakeAdapter) ExitOK(code int) bool   { return code == 0 }
func (*fakeAdapter) Findings(context.Context, job.Job, string) ([]finding.Finding, error) {
	return nil, nil
}
func (*fakeAdapter) Version(context.Context) (string, error) { return "fake 1.0", nil }
func (a *fakeAdapter) Check(context.Context) error           { return a.checkErr }

func fakeAdapters(a runner.Adapter) map[string]func() runner.Adapter {
	return map[string]func() runner.Adapter{"fake": func() runner.Adapter { return a }}
}

// testConfig is a valid config over a fresh job directory.
func testConfig(t *testing.T, a runner.Adapter) config {
	t.Helper()
	cfg, err := loadConfig(env(map[string]string{
		"OUTRIDER_SCANNER": "fake",
		"OUTRIDER_JOB_DIR": t.TempDir(),
	}), fakeAdapters(a))
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	return cfg
}

func TestLoadConfigDefaults(t *testing.T) {
	a := &fakeAdapter{}
	cfg, err := loadConfig(env(map[string]string{"OUTRIDER_SCANNER": "fake"}), fakeAdapters(a))
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	if cfg.scanner != "fake" || cfg.adapter != a || cfg.dir.Path() != "/job" || cfg.logLevel != slog.LevelInfo {
		t.Fatalf("cfg = %+v, want the fake scanner on /job at info", cfg)
	}
}

func TestLoadConfigReadsTheEnvironment(t *testing.T) {
	cfg, err := loadConfig(env(map[string]string{
		"OUTRIDER_SCANNER":   "fake",
		"OUTRIDER_JOB_DIR":   "/jobs/fake",
		"OUTRIDER_LOG_LEVEL": "debug",
	}), fakeAdapters(&fakeAdapter{}))
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	if cfg.dir.Path() != "/jobs/fake" || cfg.logLevel != slog.LevelDebug {
		t.Fatalf("cfg = %+v, want /jobs/fake at debug", cfg)
	}
}

func TestLoadConfigNeedsAKnownScanner(t *testing.T) {
	for _, scanner := range []string{"", "zap"} {
		_, err := loadConfig(env(map[string]string{
			"OUTRIDER_SCANNER":   scanner,
			"OUTRIDER_LOG_LEVEL": "loud",
		}), fakeAdapters(&fakeAdapter{}))
		if err == nil {
			t.Fatalf("loadConfig accepted OUTRIDER_SCANNER %q", scanner)
		}
		for _, field := range []string{"OUTRIDER_SCANNER", "OUTRIDER_LOG_LEVEL"} {
			if !strings.Contains(err.Error(), field) {
				t.Fatalf("error %q does not name %s", err, field)
			}
		}
	}
}

// The image sets OUTRIDER_SCANNER, and a runner without one stops at once.
func TestRunFailsAtStartWithoutAScanner(t *testing.T) {
	t.Setenv("OUTRIDER_SCANNER", "")
	done := make(chan int, 1)
	go func() { done <- run(nil) }()
	select {
	case code := <-done:
		if code != 1 {
			t.Fatalf("exit = %d, want 1", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("run did not stop without a scanner")
	}
	if code := run([]string{"frobnicate"}); code != 2 {
		t.Fatalf("exit = %d for an unknown subcommand, want 2", code)
	}
}

func testJob() job.Job {
	return job.Job{
		ID:       "7-fake",
		ScanID:   7,
		Scanner:  "fake",
		Level:    job.Safe,
		URLs:     []string{"https://site.example/"},
		Headers:  job.Headers{{Name: "Cookie", Value: "session=1"}},
		Proxy:    "http://outrider-egress:3128",
		Deadline: time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC),
		Rate:     job.Rate{RequestsPerSecond: 10, Concurrency: 2},
	}
}

func TestSubmitReadsTheJobFromStdin(t *testing.T) {
	cfg := testConfig(t, &fakeAdapter{})
	b, err := json.Marshal(testJob())
	if err != nil {
		t.Fatal(err)
	}
	var errOut bytes.Buffer
	if code := submit(cfg, bytes.NewReader(b), &errOut); code != 0 {
		t.Fatalf("submit exit = %d, stderr %q", code, errOut.String())
	}
	got, ok, err := cfg.dir.Job()
	if err != nil || !ok {
		t.Fatalf("Job() = ok %v, %v", ok, err)
	}
	if !reflect.DeepEqual(got, testJob()) {
		t.Fatalf("job = %+v, want %+v", got, testJob())
	}
}

func TestSubmitRefusesABadJob(t *testing.T) {
	badHeader := testJob()
	badHeader.Headers[0].Value = "a\r\nX-Injected: 1"
	b, err := json.Marshal(badHeader)
	if err != nil {
		t.Fatal(err)
	}
	for name, in := range map[string]string{"not JSON": "{", "bad header": string(b)} {
		t.Run(name, func(t *testing.T) {
			cfg := testConfig(t, &fakeAdapter{})
			var errOut bytes.Buffer
			if code := submit(cfg, strings.NewReader(in), &errOut); code != 1 {
				t.Fatalf("submit exit = %d, want 1", code)
			}
			if _, ok, err := cfg.dir.Job(); ok || err != nil {
				t.Fatalf("Job() = ok %v, %v, want no job", ok, err)
			}
		})
	}
}

func TestHealthcheck(t *testing.T) {
	notADir := filepath.Join(t.TempDir(), "job")
	if err := os.WriteFile(notADir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name  string
		dir   string
		check error
		want  int
	}{
		{"passes", "", nil, 0},
		{"fails on an unwritable dir", notADir, nil, 1},
		{"fails when the tool check fails", "", errors.New("zap.sh is missing"), 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testConfig(t, &fakeAdapter{checkErr: tc.check})
			if tc.dir != "" {
				cfg.dir = job.NewDir(tc.dir)
			}
			var out bytes.Buffer
			if code := healthcheck(t.Context(), cfg, &out); code != tc.want {
				t.Fatalf("healthcheck exit = %d, want %d, output %q", code, tc.want, out.String())
			}
			entries, err := os.ReadDir(cfg.dir.Path())
			if tc.dir == "" && (err != nil || len(entries) != 0) {
				t.Fatalf("the healthcheck left %v in the job directory, %v", entries, err)
			}
		})
	}
}

func TestStatusAndFindingsPrintTheirFiles(t *testing.T) {
	cfg := testConfig(t, &fakeAdapter{})
	var out, errOut bytes.Buffer
	if code := printStatus(cfg, &out, &errOut); code != 1 {
		t.Fatalf("status exit = %d without a status.json, want 1", code)
	}
	if code := printFindings(cfg, &out, &errOut); code != 1 {
		t.Fatalf("findings exit = %d without a findings.json, want 1", code)
	}

	status := job.Status{JobID: "7-fake", State: job.Running, Phase: "crawling", UpdatedAt: time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)}
	if err := cfg.dir.WriteStatus(status); err != nil {
		t.Fatal(err)
	}
	found := []finding.Finding{{Scanner: "fake", RuleID: "1", Host: "site.example", Title: "t", Severity: finding.Low, Locations: []finding.Location{}, LocationCount: 0}}
	if err := cfg.dir.WriteFindings(found); err != nil {
		t.Fatal(err)
	}

	out.Reset()
	if code := printStatus(cfg, &out, &errOut); code != 0 {
		t.Fatalf("status exit = %d, stderr %q", code, errOut.String())
	}
	var gotStatus job.Status
	if err := json.Unmarshal(out.Bytes(), &gotStatus); err != nil || gotStatus != status {
		t.Fatalf("status printed %q, %v", out.String(), err)
	}
	out.Reset()
	if code := printFindings(cfg, &out, &errOut); code != 0 {
		t.Fatalf("findings exit = %d, stderr %q", code, errOut.String())
	}
	var gotFindings []finding.Finding
	if err := json.Unmarshal(out.Bytes(), &gotFindings); err != nil || !reflect.DeepEqual(gotFindings, found) {
		t.Fatalf("findings printed %q, %v", out.String(), err)
	}
}
