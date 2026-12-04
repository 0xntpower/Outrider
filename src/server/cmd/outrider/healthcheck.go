package main

import (
	"context"
	"io"

	"outrider/internal/platform/httpserve"
)

// healthcheck probes the server that OUTRIDER_LISTEN in getenv configures and
// returns the exit code. A bad OUTRIDER_LISTEN fails it, saying why on out.
func healthcheck(ctx context.Context, getenv func(string) string, out io.Writer) int {
	return httpserve.Healthcheck(ctx, listenEnv, listenAddr(getenv), out)
}
