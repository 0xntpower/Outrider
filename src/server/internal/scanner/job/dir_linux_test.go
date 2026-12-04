package job_test

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"outrider/internal/scanner/job"
)

// A FIFO the scanner side plants must not hang the server: opening one waits
// for its other end, and these calls take no context. The calls run against
// real FIFOs, so the test stays outside synctest and waits on a real timeout.
func TestDirRefusesSpecialFiles(t *testing.T) {
	cases := []struct {
		name  string
		fifos []string
		call  func(job.Dir) error
		// after checks a call that succeeds. A nil after means the call must fail.
		after func(t *testing.T, dir string, d job.Dir)
	}{
		{"Status", []string{job.StatusFile}, func(d job.Dir) error {
			_, _, err := d.Status()
			return err
		}, nil},
		{"Findings", []string{job.FindingsFile}, func(d job.Dir) error {
			_, err := d.Findings()
			return err
		}, nil},
		{"Job", []string{job.JobFile}, func(d job.Dir) error {
			_, _, err := d.Job()
			return err
		}, nil},
		{"Submit", []string{job.JobFile + ".tmp"}, func(d job.Dir) error {
			return d.Submit(sampleJob())
		}, nil},
		{"WriteStatus", []string{job.StatusFile + ".tmp"}, func(d job.Dir) error {
			return d.WriteStatus(job.Status{JobID: "42-zap", State: job.Running})
		}, nil},
		{"Cancel through a planted temporary file", []string{job.CancelFile + ".tmp"}, job.Dir.Cancel, nil},
		{"Work", []string{job.WorkDir}, func(d job.Dir) error {
			_, err := d.Work()
			return err
		}, nil},
		{"Cancel replaces a planted cancel", []string{job.CancelFile}, job.Dir.Cancel, func(t *testing.T, dir string, d job.Dir) {
			fi, err := os.Lstat(filepath.Join(dir, job.CancelFile))
			if err != nil || !fi.Mode().IsRegular() || !d.CancelRequested() {
				t.Fatalf("cancel after Cancel: %v, %v", fi, err)
			}
		}},
		{"Clear", []string{job.StatusFile, filepath.Join(job.WorkDir, "pipe")}, job.Dir.Clear, func(t *testing.T, dir string, _ job.Dir) {
			assertEntries(t, dir)
		}},
	}
	// With nothing at the other end, a plain open of the FIFO waits. With the
	// other end held open, as a scanner can, the open returns but a read waits
	// for data that never comes.
	ends := []struct {
		name string
		hold bool
	}{{"nothing at the other end", false}, {"other end held open", true}}

	for _, c := range cases {
		for _, end := range ends {
			t.Run(c.name+", "+end.name, func(t *testing.T) {
				dir := t.TempDir()
				plantFIFOs(t, dir, c.fifos, end.hold)
				d := job.NewDir(dir)

				done := make(chan error, 1)
				go func() { done <- c.call(d) }()
				var err error
				select {
				case err = <-done:
				case <-time.After(2 * time.Second):
					t.Fatal("still blocked after 2s")
				}

				if c.after == nil {
					if err == nil {
						t.Fatal("succeeded on a FIFO")
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				c.after(t, dir, d)
			})
		}
	}
}

func plantFIFOs(t *testing.T, dir string, names []string, hold bool) {
	t.Helper()
	for _, name := range names {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := syscall.Mkfifo(path, 0o600); err != nil {
			t.Fatal(err)
		}
		if !hold {
			continue
		}
		// O_RDWR opens a FIFO at once on Linux and counts as both ends.
		f, err := os.OpenFile(path, os.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.Close() })
	}
}
