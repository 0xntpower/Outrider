package scan_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"outrider/internal/egress"
	"outrider/internal/scan"
	"outrider/internal/scanner/job"
	"outrider/internal/scanner/nuclei"
	"outrider/internal/scanner/testssl"
	"outrider/internal/scanner/zap"
)

// A scanner shares its uid with the server, so it can leave a directory in
// its job volume that the server cannot empty, made read-only with a file in
// it. Recover logs that and goes on, since a server that exits would restart
// into the same failure, and the scanner's next run fails when its directory
// cannot be cleared. A scope Recover cannot clear still fails it, since
// egress would keep admitting the interrupted scan's hosts.
//
// Run as root, as Docker Desktop runs the gate, the server can remove the
// directory whatever its mode, and the test checks the rest.
func TestRecoverGoesOnPastAJobDirectoryItCannotClear(t *testing.T) {
	logs := captureLogs(t)
	f := newFixture(t)
	jobs := t.TempDir()
	locked := filepath.Join(jobs, job.WorkDir, "locked")
	if err := os.MkdirAll(locked, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(locked, "left"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(locked, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		// So that TempDir's own cleanup can remove it.
		if err := os.Chmod(locked, 0o700); err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Error(err)
		}
	})
	svc := f.newService(map[string]scan.Scanner{
		nuclei.Name: f.dir(nuclei.Name), testssl.Name: f.dir(testssl.Name), zap.Name: job.NewDir(jobs),
	})
	if err := f.scope.Publish(egress.Scope{ScanID: 1}); err != nil {
		t.Fatal(err)
	}

	if err := svc.Recover(t.Context()); err != nil {
		t.Fatalf("Recover: %v", err)
	}
	if f.scope.live() {
		t.Error("the scope is still published")
	}
	for _, n := range []string{nuclei.Name, testssl.Name} {
		if c := f.dir(n).cleared(); c != 1 {
			t.Errorf("%s directory cleared %d times, want 1", n, c)
		}
	}
	if _, err := os.Lstat(filepath.Join(locked, "left")); err == nil {
		logged := false
		for _, rec := range logs.records(t) {
			logged = logged || rec["msg"] == "cannot clear a job directory, its scanner's runs fail until it clears" &&
				rec["level"] == "ERROR" && rec["scanner"] == zap.Name
		}
		if !logged {
			t.Error("Recover did not log the job directory it could not clear")
		}
	}

	f.scope.failClear(errors.New("read-only file system"))
	if err := svc.Recover(t.Context()); err == nil {
		t.Fatal("Recover passed without clearing the scope")
	}
}
