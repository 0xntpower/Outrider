package runner_test

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"outrider/internal/scanner/job"
)

func TestRunnerKillsAToolThatIgnoresTerm(t *testing.T) {
	h := newHarness(t)
	h.start(&fakeAdapter{mode: "stubborn"})
	h.submit(time.Minute)
	h.phase("stubborn")
	b, err := os.ReadFile(filepath.Join(h.dir, job.WorkDir, "child.pid"))
	if err != nil {
		t.Fatal(err)
	}
	child, err := strconv.Atoi(string(b))
	if err != nil {
		t.Fatal(err)
	}

	cancelled := time.Now()
	if err := h.d.Cancel(); err != nil {
		t.Fatalf("Cancel: %v", err)
	}
	wantState(t, h.finished(), job.Cancelled, "")
	if took := time.Since(cancelled); took < stopGrace {
		t.Fatalf("the job ended %v after the cancel, before the %v grace ran out", took, stopGrace)
	}
	if !strings.Contains(h.log.String(), killedMsg) {
		t.Fatalf("the runner did not log the kill:\n%s", h.log)
	}
	for deadline := time.Now().Add(5 * time.Second); alive(t, child); {
		if time.Now().After(deadline) {
			t.Fatalf("the tool's child %d outlived the tool", child)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// alive reports whether pid runs. A zombie has died and waits only for its
// parent to reap it.
func alive(t *testing.T, pid int) bool {
	t.Helper()
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if errors.Is(err, fs.ErrNotExist) {
		return false
	}
	if err != nil {
		t.Fatal(err)
	}
	// The state follows the command name, which is in parentheses.
	i := bytes.LastIndexByte(b, ')')
	return i < 0 || i+2 >= len(b) || b[i+2] != 'Z'
}
