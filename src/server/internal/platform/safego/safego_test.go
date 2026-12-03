package safego_test

import (
	"strings"
	"testing"

	"outrider/internal/platform/safego"
)

func TestSafegoRecoversPanic(t *testing.T) {
	err := <-safego.Go(func() error { panic("boom") })
	if err == nil || !strings.Contains(err.Error(), "panic: boom") {
		t.Fatalf("err = %v, want the panic delivered as an error", err)
	}
}
