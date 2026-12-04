package egress_test

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"outrider/internal/egress"
)

func TestReadsRefuseFilesOverTheirCap(t *testing.T) {
	caps := []struct {
		file  string
		limit int
		body  string
		read  func(dir string) error
	}{
		{"scope.json", 1 << 20, `{"scan_id":7}`, func(dir string) error {
			_, _, err := egress.ReadScope(filepath.Join(dir, "scope.json"))
			return err
		}},
		{"7.jsonl", 16 << 20, `{"scan_id":7,"host":"cdn.example.net","port":443,"reason":"host out of scope"}`, func(dir string) error {
			_, err := egress.ReadRefusals(dir, 7)
			return err
		}},
	}
	for _, c := range caps {
		t.Run(c.file, func(t *testing.T) {
			dir := t.TempDir()
			// Valid content padded with spaces up to a final newline, so a
			// reader that cut the file at the cap would still parse it.
			write := func(size int) {
				b := bytes.Repeat([]byte(" "), size)
				copy(b, c.body)
				b[size-1] = '\n'
				if err := os.WriteFile(filepath.Join(dir, c.file), b, 0o600); err != nil {
					t.Fatal(err)
				}
			}

			write(c.limit)
			if err := c.read(dir); err != nil {
				t.Fatalf("a file of exactly %d bytes: %v", c.limit, err)
			}
			write(c.limit + 1)
			err := c.read(dir)
			if err == nil {
				t.Fatalf("a file of %d bytes was read", c.limit+1)
			}
			if !strings.Contains(err.Error(), c.file) || !strings.Contains(err.Error(), strconv.Itoa(c.limit)) {
				t.Fatalf("error %q does not name %s and %d", err, c.file, c.limit)
			}
		})
	}
}

// egress writes the refusal log and the server reads it, and a compromised
// egress can plant anything there. A link it plants must not lead a read or a
// write to a file outside the directory.
func TestFilesNeverFollowALinkOutside(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "outrider.db")
	if err := os.WriteFile(outside, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for _, name := range []string{"scope.json", "scope.json.tmp", "7.jsonl"} {
		if err := os.Symlink(outside, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	scope := filepath.Join(dir, "scope.json")

	if _, _, err := egress.ReadScope(scope); err == nil {
		t.Fatal("ReadScope read through a link out of the directory")
	}
	if err := egress.WriteScope(scope, egress.Scope{ScanID: 7}); err == nil {
		t.Fatal("WriteScope wrote through a link out of the directory")
	}
	if _, err := egress.ReadRefusals(dir, 7); err == nil {
		t.Fatal("ReadRefusals read through a link out of the directory")
	}
	if err := egress.AppendRefusal(dir, refusalAt(7, "cdn.example.net", egress.ReasonOutOfScope, 1)); err == nil {
		t.Fatal("AppendRefusal wrote through a link out of the directory")
	}
	// Removing a link removes the link, never what it points at.
	if err := egress.ClearScope(scope); err != nil {
		t.Fatalf("ClearScope: %v", err)
	}
	if err := egress.PruneRefusals(dir, 8); err != nil {
		t.Fatalf("PruneRefusals: %v", err)
	}
	assertEntries(t, dir, "scope.json.tmp")
	if b, err := os.ReadFile(outside); err != nil || string(b) != "keep" {
		t.Fatalf("the file outside holds %q, %v", b, err)
	}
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
