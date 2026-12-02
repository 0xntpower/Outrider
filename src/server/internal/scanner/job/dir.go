package job

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"outrider/internal/finding"
)

// The names inside a job directory.
const (
	JobFile      = "job.json"
	StatusFile   = "status.json"
	FindingsFile = "findings.json"
	CancelFile   = "cancel"
	WorkDir      = "work"
)

// The most a read takes from each file. The scanner side can write every file
// in the directory, so a larger file is an error, never a truncated parse.
const (
	maxJobSize      = 1 << 20
	maxStatusSize   = 64 << 10
	maxFindingsSize = 64 << 20
)

// ErrPending is returned by Submit while the directory still holds a job.
var ErrPending = errors.New("a job is already pending")

// Dir is one scanner's job directory, on the volume that the server and that
// scanner share.
//
// The server writes job.json to start a job and the empty file cancel to stop
// it. The runner rewrites status.json while the job runs, and writes
// findings.json once at the end, before the terminal status, so a server that
// sees a terminal state can read the findings. When the job ends the runner
// removes job.json, which holds the session. The tool keeps its own files
// under work/. The server clears the directory on start and once it has stored
// a job's results.
//
// Every file is written to a temporary name in the directory and renamed into
// place, so a reader never sees half of one. No operation follows a symbolic
// link out of the directory: the scanner side runs third-party code against
// hostile sites, and a link it planted would otherwise turn a server read or
// write into one of a file the scanner cannot reach.
//
// Safe for one writer per file: the server writes job.json and cancel, the
// runner the rest. File operations take no context, since the os package
// cannot cancel them.
type Dir struct {
	path string
}

// NewDir returns the job directory at path, which must exist.
func NewDir(path string) Dir {
	return Dir{path: path}
}

// Path returns the directory's path.
func (d Dir) Path() string {
	return d.path
}

// Submit writes j to job.json for the runner. It returns ErrPending while
// job.json exists, so a job is never replaced before its runner removed it.
func (d Dir) Submit(j Job) error {
	return d.in(func(r *os.Root) error {
		_, err := r.Lstat(JobFile)
		switch {
		case err == nil:
			return ErrPending
		case !errors.Is(err, fs.ErrNotExist):
			return err
		}
		return writeJSON(r, JobFile, j)
	})
}

// Status reads status.json. ok is false while the runner has not written one.
// A status without a state is an error.
func (d Dir) Status() (s Status, ok bool, err error) {
	s, ok, err = read[Status](d, StatusFile, maxStatusSize)
	if err != nil || !ok {
		return Status{}, false, err
	}
	if !s.State.valid() {
		return Status{}, false, fmt.Errorf("job directory %s: %s has no state", d.path, StatusFile)
	}
	return s, true, nil
}

// Findings reads findings.json. A missing file is an error that matches
// fs.ErrNotExist.
func (d Dir) Findings() ([]finding.Finding, error) {
	found, ok, err := read[[]finding.Finding](d, FindingsFile, maxFindingsSize)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("job directory %s: %s: %w", d.path, FindingsFile, fs.ErrNotExist)
	}
	return found, nil
}

// Cancel asks the runner to stop the job. Calling it again changes nothing.
func (d Dir) Cancel() error {
	return d.in(func(r *os.Root) error {
		return r.WriteFile(CancelFile, nil, 0o600)
	})
}

// Clear removes everything inside the directory and keeps the directory.
func (d Dir) Clear() error {
	return d.in(func(r *os.Root) error {
		entries, err := fs.ReadDir(r.FS(), ".")
		if err != nil {
			return err
		}
		for _, e := range entries {
			if err := r.RemoveAll(e.Name()); err != nil {
				return err
			}
		}
		return nil
	})
}

// Job reads job.json. ok is false while no job is pending.
func (d Dir) Job() (Job, bool, error) {
	return read[Job](d, JobFile, maxJobSize)
}

// WriteStatus replaces status.json with s.
func (d Dir) WriteStatus(s Status) error {
	return d.in(func(r *os.Root) error {
		return writeJSON(r, StatusFile, s)
	})
}

// WriteFindings writes findings.json. The runner calls it once, before it
// writes the terminal status.
func (d Dir) WriteFindings(findings []finding.Finding) error {
	return d.in(func(r *os.Root) error {
		return writeJSON(r, FindingsFile, findings)
	})
}

// CancelRequested reports whether the server asked the runner to stop. An
// error reading the directory reads as no request.
func (d Dir) CancelRequested() bool {
	_, err := os.Lstat(filepath.Join(d.path, CancelFile))
	return err == nil
}

// RemoveJob removes job.json, and with it the session. A missing job.json is
// not an error, so the runner can repeat it.
func (d Dir) RemoveJob() error {
	return d.in(func(r *os.Root) error {
		if err := r.Remove(JobFile); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	})
}

// Work returns the path of work/, the tool's working directory, and creates
// it if it does not exist yet.
func (d Dir) Work() (string, error) {
	err := d.in(func(r *os.Root) error {
		return r.MkdirAll(WorkDir, 0o700)
	})
	if err != nil {
		return "", err
	}
	return filepath.Join(d.path, WorkDir), nil
}

// in runs fn on the directory opened as an os.Root, which refuses every path
// and link that leads outside it.
func (d Dir) in(fn func(*os.Root) error) error {
	r, err := os.OpenRoot(d.path)
	if err != nil {
		return fmt.Errorf("job directory: %w", err)
	}
	defer r.Close()
	if err := fn(r); err != nil {
		return fmt.Errorf("job directory %s: %w", d.path, err)
	}
	return nil
}

// read decodes the named file, refusing one larger than limit bytes. ok is
// false when the file does not exist.
func read[T any](d Dir, name string, limit int64) (v T, ok bool, err error) {
	err = d.in(func(r *os.Root) error {
		f, err := r.Open(name)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		defer f.Close()
		b, err := io.ReadAll(io.LimitReader(f, limit+1))
		if err != nil {
			return fmt.Errorf("read %s: %w", name, err)
		}
		if int64(len(b)) > limit {
			return fmt.Errorf("%s is larger than %d bytes", name, limit)
		}
		if err := json.Unmarshal(b, &v); err != nil {
			return fmt.Errorf("decode %s: %w", name, err)
		}
		ok = true
		return nil
	})
	return v, ok, err
}

// writeJSON writes v to the named file through a temporary file and a rename.
func writeJSON(r *os.Root, name string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("encode %s: %w", name, err)
	}
	// One writer per file, so a fixed temporary name cannot collide. A write
	// that fails leaves it for the next write or Clear to replace.
	tmp := name + ".tmp"
	if err := r.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return r.Rename(tmp, name)
}
