package egress_test

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"outrider/internal/egress"
)

// A FIFO planted in the refusal log must not hang the server, and none in
// the scope directory may hang egress: opening one waits for its other end,
// and these calls take no context. The calls run against real FIFOs, so the
// test stays outside synctest and waits on a real timeout.
func TestFilesRefuseSpecialFiles(t *testing.T) {
	cases := []struct {
		name string
		fifo string
		call func(dir string) error
	}{
		{"ReadScope", "scope.json", func(dir string) error {
			_, _, err := egress.ReadScope(filepath.Join(dir, "scope.json"))
			return err
		}},
		{"WriteScope", "scope.json.tmp", func(dir string) error {
			return egress.WriteScope(filepath.Join(dir, "scope.json"), egress.Scope{ScanID: 7})
		}},
		{"ReadRefusals", "7.jsonl", func(dir string) error {
			_, err := egress.ReadRefusals(dir, 7)
			return err
		}},
		{"AppendRefusal", "7.jsonl", func(dir string) error {
			return egress.AppendRefusal(dir, refusalAt(7, "cdn.example.net", egress.ReasonOutOfScope, 1))
		}},
	}
	// With nothing at the other end, a plain open of the FIFO waits. With the
	// other end held open, the open returns but a read waits for data that
	// never comes.
	for _, c := range cases {
		for _, hold := range []bool{false, true} {
			name := c.name + ", nothing at the other end"
			if hold {
				name = c.name + ", other end held open"
			}
			t.Run(name, func(t *testing.T) {
				dir := t.TempDir()
				path := filepath.Join(dir, c.fifo)
				if err := syscall.Mkfifo(path, 0o600); err != nil {
					t.Fatal(err)
				}
				if hold {
					// O_RDWR opens a FIFO at once on Linux and counts as both ends.
					f, err := os.OpenFile(path, os.O_RDWR, 0)
					if err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { f.Close() })
				}

				done := make(chan error, 1)
				go func() { done <- c.call(dir) }()
				select {
				case err := <-done:
					if err == nil {
						t.Fatal("succeeded on a FIFO")
					}
				case <-time.After(2 * time.Second):
					t.Fatal("still blocked after 2s")
				}
			})
		}
	}
}
