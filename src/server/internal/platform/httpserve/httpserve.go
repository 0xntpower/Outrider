// Package httpserve runs a command's HTTP server: the check of its listen
// address, the loop that serves until a signal and then drains, and the
// healthcheck that the command's image runs against it. name, wherever a
// function takes it, is the environment variable the listen address came
// from, which the errors name.
package httpserve

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"time"

	"outrider/internal/platform/safego"
)

// healthcheckTimeout bounds the whole probe, from connect to the last body byte.
const healthcheckTimeout = 3 * time.Second

// ListenPort is the port of listen, which must be host:port with a numeric
// port from 1 to 65535. The host may be empty. Port 0, a random port, is
// refused because the healthcheck could not find it.
func ListenPort(name, listen string) (int, error) {
	_, port, err := net.SplitHostPort(listen)
	if err != nil {
		return 0, fmt.Errorf("%s %q is not host:port: %w", name, listen, err)
	}
	n, err := strconv.Atoi(port)
	if err != nil {
		return 0, fmt.Errorf("%s %q: port %q is not a number: %w", name, listen, port, err)
	}
	if n < 1 || n > 65535 {
		return 0, fmt.Errorf("%s %q: port %d is not from 1 to 65535", name, listen, n)
	}
	return n, nil
}

// Serve runs srv on ln until ctx is cancelled, then drains in-flight requests
// for up to drain. It returns 0 after a clean drain, and 1 when serving stops
// on its own or the drain fails.
func Serve(ctx context.Context, logger *slog.Logger, srv *http.Server, ln net.Listener, drain time.Duration) int {
	served := safego.Go(func() error { return srv.Serve(ln) })
	select {
	case err := <-served:
		logger.ErrorContext(ctx, "server stopped unexpectedly", "error", err)
		return 1
	case <-ctx.Done():
	}
	logger.InfoContext(ctx, "shutting down", "deadline", drain.String())
	// ctx is already cancelled, and the drain still needs a deadline of its own.
	drainCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), drain)
	defer cancel()
	shutdownErr := srv.Shutdown(drainCtx)
	// Serve returns as soon as Shutdown closes the listener, so this wait is
	// short, and the goroutine has ended once it is over.
	serveErr := <-served
	if shutdownErr != nil {
		logger.ErrorContext(ctx, "drain did not finish", "error", shutdownErr)
		return 1
	}
	if !errors.Is(serveErr, http.ErrServerClosed) {
		logger.ErrorContext(ctx, "server stopped with an error", "error", serveErr)
		return 1
	}
	logger.InfoContext(ctx, "stopped")
	return 0
}

// Healthcheck probes the server listening on listen and returns the exit
// code. It is the runtime image's health check, since the image has no shell
// or curl. A bad listen address fails it, saying why on out.
func Healthcheck(ctx context.Context, name, listen string, out io.Writer) int {
	url, err := healthURL(name, listen)
	if err != nil {
		fmt.Fprintf(out, "healthcheck: %v\n", err)
		return 1
	}
	return runHealthcheck(ctx, url, out)
}

// healthURL is the /healthz URL of a server listening on listen.
func healthURL(name, listen string) (string, error) {
	port, err := ListenPort(name, listen)
	if err != nil {
		return "", err
	}
	// ponytail: always loopback, which reaches a server on every interface
	// (":8730", "0.0.0.0:8730"). A server bound to one other address would
	// need that address here.
	return "http://" + net.JoinHostPort("127.0.0.1", strconv.Itoa(port)) + "/healthz", nil
}

// runHealthcheck GETs url within healthcheckTimeout and copies the response
// body to out. It returns 0 for a 200, and 1 for any other status or a failed
// request, after writing the reason to out.
func runHealthcheck(ctx context.Context, url string, out io.Writer) int {
	ctx, cancel := context.WithTimeout(ctx, healthcheckTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		fmt.Fprintf(out, "healthcheck: %v\n", err)
		return 1
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		fmt.Fprintf(out, "healthcheck: %v\n", err)
		return 1
	}
	defer resp.Body.Close()
	if _, err = io.Copy(out, resp.Body); err != nil {
		fmt.Fprintf(out, "\nhealthcheck: reading the response of %s: %v\n", url, err)
		return 1
	}
	if resp.StatusCode != http.StatusOK {
		fmt.Fprintf(out, "\nhealthcheck: %s answered %s\n", url, resp.Status)
		return 1
	}
	return 0
}
