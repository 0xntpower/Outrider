package job_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"outrider/internal/finding"
	"outrider/internal/scanner/job"
)

func sampleJob() job.Job {
	return job.Job{
		ID:       "42-zap",
		ScanID:   42,
		Scanner:  "zap",
		Level:    job.Attack,
		URLs:     []string{"https://example.com/", "https://example.com/app"},
		Headers:  sessionHeaders(),
		Proxy:    "http://outrider-egress:3128",
		Deadline: time.Date(2026, 12, 2, 17, 4, 5, 0, time.FixedZone("CET", 3600)),
		Rate:     job.Rate{RequestsPerSecond: 20, Concurrency: 4},
	}
}

func sampleFindings() []finding.Finding {
	return []finding.Finding{{
		Scanner:       "zap",
		RuleID:        "10020",
		Host:          "example.com",
		Title:         "Missing anti-clickjacking header",
		Severity:      finding.Medium,
		Locations:     []finding.Location{{URL: "https://example.com/", Method: "GET"}},
		LocationCount: 1,
		Partial:       true,
	}}
}

func TestSubmitThenJobRoundTrips(t *testing.T) {
	d := job.NewDir(t.TempDir())
	want := sampleJob()
	if err := d.Submit(want); err != nil {
		t.Fatalf("Submit: %v", err)
	}
	got, ok, err := d.Job()
	if err != nil || !ok {
		t.Fatalf("Job() = ok %v, %v", ok, err)
	}
	if !got.Deadline.Equal(want.Deadline) {
		t.Fatalf("deadline = %v, want %v", got.Deadline, want.Deadline)
	}
	got.Deadline, want.Deadline = time.Time{}, time.Time{}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Job() = %+v\nwant %+v", got, want)
	}
	if got.Headers[0].Value != want.Headers[0].Value {
		t.Fatal("job.json did not carry the session")
	}
}

// A Tor job says so in job.json, so an adapter can run less through Tor's
// exits. A direct job's job.json leaves the field out.
func TestSubmitCarriesTor(t *testing.T) {
	for _, tor := range []bool{false, true} {
		d := job.NewDir(t.TempDir())
		j := sampleJob()
		j.Headers, j.Tor = nil, tor
		if err := d.Submit(j); err != nil {
			t.Fatalf("Submit: %v", err)
		}
		got, ok, err := d.Job()
		if err != nil || !ok || got.Tor != tor {
			t.Fatalf("Job() = Tor %v, ok %v, %v, want Tor %v", got.Tor, ok, err, tor)
		}
		raw, err := os.ReadFile(filepath.Join(d.Path(), "job.json"))
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(raw, []byte(`"tor"`)) != tor {
			t.Fatalf("job.json = %s, want a tor field only for a Tor job", raw)
		}
	}
}

func TestSubmitRefusesWhenJobPending(t *testing.T) {
	d := job.NewDir(t.TempDir())
	if err := d.Submit(sampleJob()); err != nil {
		t.Fatalf("Submit: %v", err)
	}
	if err := d.Submit(sampleJob()); !errors.Is(err, job.ErrPending) {
		t.Fatalf("second Submit = %v, want ErrPending", err)
	}

	for range 2 {
		if err := d.RemoveJob(); err != nil {
			t.Fatalf("RemoveJob: %v", err)
		}
	}
	if _, ok, err := d.Job(); err != nil || ok {
		t.Fatalf("Job() after RemoveJob = ok %v, %v", ok, err)
	}
	if err := d.Submit(sampleJob()); err != nil {
		t.Fatalf("Submit after RemoveJob: %v", err)
	}
}

func TestSubmitRefusesAnUnsetLevel(t *testing.T) {
	dir := t.TempDir()
	j := sampleJob()
	j.Level = 0
	if err := job.NewDir(dir).Submit(j); err == nil {
		t.Fatal("Submit of a job without a level succeeded")
	}
	assertEntries(t, dir)
}

func TestStatusAbsent(t *testing.T) {
	d := job.NewDir(t.TempDir())
	if _, ok, err := d.Status(); err != nil || ok {
		t.Fatalf("Status() = ok %v, %v, want absent", ok, err)
	}
	if _, ok, err := d.Job(); err != nil || ok {
		t.Fatalf("Job() = ok %v, %v, want absent", ok, err)
	}
	if _, err := d.Findings(); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("Findings() = %v, want ErrNotExist", err)
	}
}

func TestStatusWithoutStateIsRefused(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, job.StatusFile), []byte(`{"job_id":"42-zap"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := job.NewDir(dir).Status(); err == nil {
		t.Fatal("Status() accepted a status without a state")
	}
}

func TestWritesLeaveNoTempFiles(t *testing.T) {
	dir := t.TempDir()
	d := job.NewDir(dir)
	if err := d.Submit(sampleJob()); err != nil {
		t.Fatalf("Submit: %v", err)
	}
	running := job.Status{JobID: "42-zap", State: job.Running, Phase: "spidering", Version: "2.16.1", UpdatedAt: time.Date(2026, 12, 2, 16, 0, 0, 0, time.UTC)}
	done := job.Status{JobID: "42-zap", State: job.TimedOut, Error: "deadline passed", UpdatedAt: time.Date(2026, 12, 2, 16, 5, 0, 0, time.UTC)}
	for _, s := range []job.Status{running, done} {
		if err := d.WriteStatus(s); err != nil {
			t.Fatalf("WriteStatus: %v", err)
		}
	}
	if err := d.WriteFindings(sampleFindings()); err != nil {
		t.Fatalf("WriteFindings: %v", err)
	}

	assertEntries(t, dir, job.FindingsFile, job.JobFile, job.StatusFile)

	got, ok, err := d.Status()
	if err != nil || !ok || !reflect.DeepEqual(got, done) {
		t.Fatalf("Status() = %+v, ok %v, %v, want %+v", got, ok, err, done)
	}
	found, err := d.Findings()
	if err != nil || !reflect.DeepEqual(found, sampleFindings()) {
		t.Fatalf("Findings() = %+v, %v", found, err)
	}
}

func TestClearRemovesEverything(t *testing.T) {
	dir := t.TempDir()
	d := job.NewDir(dir)
	if d.Path() != dir {
		t.Fatalf("Path() = %q, want %q", d.Path(), dir)
	}
	if err := d.Submit(sampleJob()); err != nil {
		t.Fatalf("Submit: %v", err)
	}
	if err := d.WriteStatus(job.Status{JobID: "42-zap", State: job.Running}); err != nil {
		t.Fatalf("WriteStatus: %v", err)
	}
	if err := d.WriteFindings(sampleFindings()); err != nil {
		t.Fatalf("WriteFindings: %v", err)
	}
	if err := d.Cancel(); err != nil {
		t.Fatalf("Cancel: %v", err)
	}
	work, err := d.Work()
	if err != nil {
		t.Fatalf("Work: %v", err)
	}
	if work != filepath.Join(dir, job.WorkDir) {
		t.Fatalf("Work() = %q, want %q", work, filepath.Join(dir, job.WorkDir))
	}
	if again, err := d.Work(); err != nil || again != work {
		t.Fatalf("second Work() = %q, %v", again, err)
	}
	if err := os.WriteFile(filepath.Join(work, "report.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}

	for range 2 {
		if err := d.Clear(); err != nil {
			t.Fatalf("Clear: %v", err)
		}
		assertEntries(t, dir)
	}
}

func TestRemoveWorkKeepsTheRest(t *testing.T) {
	dir := t.TempDir()
	d := job.NewDir(dir)
	if err := d.Submit(sampleJob()); err != nil {
		t.Fatalf("Submit: %v", err)
	}
	work, err := d.Work()
	if err != nil {
		t.Fatalf("Work: %v", err)
	}
	if err := os.WriteFile(filepath.Join(work, "report.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := d.RemoveWork(); err != nil {
			t.Fatalf("RemoveWork: %v", err)
		}
		assertEntries(t, dir, job.JobFile)
	}
}

// The tool can replace work/ with a link, and removing work/ must remove the
// link, not what it leads to.
func TestRemoveWorkNeverFollowsALinkOutside(t *testing.T) {
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "keep"), []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(dir, job.WorkDir)); err != nil {
		t.Fatal(err)
	}
	if err := job.NewDir(dir).RemoveWork(); err != nil {
		t.Fatalf("RemoveWork: %v", err)
	}
	assertEntries(t, dir)
	if b, err := os.ReadFile(filepath.Join(outside, "keep")); err != nil || string(b) != "keep" {
		t.Fatalf("the file outside holds %q, %v", b, err)
	}
}

func TestCancelRequested(t *testing.T) {
	d := job.NewDir(t.TempDir())
	if d.CancelRequested() {
		t.Fatal("a fresh directory reports a cancel")
	}
	for range 2 {
		if err := d.Cancel(); err != nil {
			t.Fatalf("Cancel: %v", err)
		}
		if !d.CancelRequested() {
			t.Fatal("CancelRequested() = false after Cancel")
		}
	}
}

// The scanner container shares the directory and runs third-party code, so a
// link it plants must not lead the server to a file outside the directory.
func TestDirNeverFollowsALinkOutside(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "outrider.db")
	if err := os.WriteFile(outside, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for _, name := range []string{job.CancelFile, job.StatusFile, job.FindingsFile, job.JobFile + ".tmp"} {
		if err := os.Symlink(outside, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	d := job.NewDir(dir)

	if err := d.Submit(sampleJob()); err == nil {
		t.Fatal("Submit wrote through a link out of the directory")
	}
	// Cancel renames its file over the link, so the link goes and the file
	// outside stays as it was.
	if err := d.Cancel(); err != nil {
		t.Fatalf("Cancel: %v", err)
	}
	if fi, err := os.Lstat(filepath.Join(dir, job.CancelFile)); err != nil || !fi.Mode().IsRegular() {
		t.Fatalf("cancel after Cancel: %v, %v", fi, err)
	}
	if _, _, err := d.Status(); err == nil {
		t.Fatal("Status read through a link out of the directory")
	}
	if _, err := d.Findings(); err == nil {
		t.Fatal("Findings read through a link out of the directory")
	}
	if b, err := os.ReadFile(outside); err != nil || string(b) != "keep" {
		t.Fatalf("the file outside holds %q, %v", b, err)
	}
	if err := d.Clear(); err != nil {
		t.Fatalf("Clear: %v", err)
	}
	if _, err := os.Stat(outside); err != nil {
		t.Fatalf("Clear removed the file outside: %v", err)
	}
}

func TestReadsRefuseFilesOverTheirCap(t *testing.T) {
	jobJSON, err := json.Marshal(sampleJob())
	if err != nil {
		t.Fatal(err)
	}
	caps := []struct {
		file  string
		limit int
		body  string
		read  func(job.Dir) error
	}{
		{job.JobFile, 1 << 20, string(jobJSON), func(d job.Dir) error {
			_, _, err := d.Job()
			return err
		}},
		{job.StatusFile, 64 << 10, `{"job_id":"42-zap","state":"running"}`, func(d job.Dir) error {
			_, _, err := d.Status()
			return err
		}},
		{job.FindingsFile, 64 << 20, `[]`, func(d job.Dir) error {
			_, err := d.Findings()
			return err
		}},
	}
	for _, c := range caps {
		t.Run(c.file, func(t *testing.T) {
			dir := t.TempDir()
			d := job.NewDir(dir)
			// Valid JSON padded with trailing spaces, so a reader that cut the
			// file at the cap would still parse it.
			write := func(size int) {
				b := bytes.Repeat([]byte(" "), size)
				copy(b, c.body)
				if err := os.WriteFile(filepath.Join(dir, c.file), b, 0o600); err != nil {
					t.Fatal(err)
				}
			}

			write(c.limit)
			if err := c.read(d); err != nil {
				t.Fatalf("a file of exactly %d bytes: %v", c.limit, err)
			}
			write(c.limit + 1)
			err := c.read(d)
			if err == nil {
				t.Fatalf("a file of %d bytes was read", c.limit+1)
			}
			if !strings.Contains(err.Error(), c.file) || !strings.Contains(err.Error(), strconv.Itoa(c.limit)) {
				t.Fatalf("error %q does not name %s and %d", err, c.file, c.limit)
			}
		})
	}
}

// An entry Clear cannot remove, one the scanner side made so, does not stop
// it: job.json, which holds the session, goes even when an entry that sorts
// before it stays, and the error names the entry that stayed.
func TestClearGoesOnPastAnEntryItCannotRemove(t *testing.T) {
	dir := t.TempDir()
	d := job.NewDir(dir)
	if err := d.Submit(sampleJob()); err != nil {
		t.Fatalf("Submit: %v", err)
	}
	if _, err := d.Work(); err != nil {
		t.Fatalf("Work: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "a-stuck"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	job.FailRemoving(t, "a-stuck", errors.New("permission denied"))

	err := d.Clear()
	if err == nil || !strings.Contains(err.Error(), "a-stuck") || !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("Clear = %v, want an error naming a-stuck", err)
	}
	assertEntries(t, dir, "a-stuck")
}

func assertEntries(t *testing.T, dir string, want ...string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	got := make([]string, 0, len(entries))
	for _, e := range entries {
		got = append(got, e.Name())
	}
	if !slices.Equal(got, want) {
		t.Fatalf("directory holds %q, want %q", got, want)
	}
}
