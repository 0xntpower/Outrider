// Package safego starts goroutines that cannot crash the process (HRG 6).
package safego

import (
	"errors"
	"fmt"
	"runtime/debug"
)

// ErrPanic matches the error Go delivers for a panic, so an owner can tell a
// panic from an ordinary failure.
var ErrPanic = errors.New("panic")

// Go runs fn in a goroutine and delivers its result on the returned
// channel. A panic in fn is delivered as an error that matches ErrPanic and
// carries the stack, instead of crashing the process. The channel holds that
// one value, so the goroutine ends whether or not its owner still receives.
func Go(fn func() error) <-chan error {
	done := make(chan error, 1)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				done <- fmt.Errorf("%w: %v\n%s", ErrPanic, r, debug.Stack())
			}
		}()
		done <- fn()
	}()
	return done
}
