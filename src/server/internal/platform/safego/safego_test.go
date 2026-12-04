package safego_test

import (
	"errors"
	"strings"
	"testing"

	"outrider/internal/platform/safego"
)

func TestSafegoRecoversPanic(t *testing.T) {
	err := <-safego.Go(func() error { panic("boom") })
	if !errors.Is(err, safego.ErrPanic) || !strings.Contains(err.Error(), "panic: boom") {
		t.Fatalf("err = %v, want the panic delivered as an error", err)
	}
}

func TestSafegoDeliversTheResult(t *testing.T) {
	want := errors.New("failed")
	if err := <-safego.Go(func() error { return want }); !errors.Is(err, want) {
		t.Fatalf("err = %v, want %v", err, want)
	}
	if err := <-safego.Go(func() error { return nil }); err != nil {
		t.Fatalf("err = %v, want nil", err)
	}
}
