package main

import (
	"bytes"
	"testing"
)

func TestHealthcheckExitsOneOnABadListenAddress(t *testing.T) {
	getenv := func(string) string { return "not-an-address" }
	var out bytes.Buffer
	if got := healthcheck(t.Context(), getenv, &out); got != 1 {
		t.Fatalf("exit = %d, want 1", got)
	}
}
