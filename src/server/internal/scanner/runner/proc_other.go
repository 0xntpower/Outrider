//go:build !linux

package runner

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"syscall"
)

// ownGroup does nothing outside Linux. The runner runs on Linux, and
// elsewhere the package only has to build.
func ownGroup(*exec.Cmd) {}

// signalTool sends sig to the tool's process alone, so a process it started
// outlives it. A process that has exited is not an error.
func signalTool(p *os.Process, sig syscall.Signal) error {
	if err := p.Signal(sig); err != nil && !errors.Is(err, os.ErrProcessDone) {
		return fmt.Errorf("signal process %d: %w", p.Pid, err)
	}
	return nil
}
