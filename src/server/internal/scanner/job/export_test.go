package job

import (
	"os"
	"testing"
)

// FailRemoving makes Clear fail to remove the entry named name with err, as
// an entry the scanner side made unremovable would, until the test ends.
// Root removes an entry whatever its mode, so a real one cannot stand in for
// it at every uid.
func FailRemoving(t *testing.T, name string, err error) {
	t.Helper()
	orig := removeEntry
	removeEntry = func(r *os.Root, n string) error {
		if n == name {
			return err
		}
		return orig(r, n)
	}
	t.Cleanup(func() { removeEntry = orig })
}
