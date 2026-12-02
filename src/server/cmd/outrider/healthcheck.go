package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"time"
)

// healthcheckTimeout bounds the whole probe, from connect to the last body byte.
const healthcheckTimeout = 3 * time.Second

// healthcheck probes the server that OUTRIDER_LISTEN in getenv configures and
// returns the exit code. It is the runtime image's health check, since the
// image has no shell or curl. A bad OUTRIDER_LISTEN fails it, saying why on out.
func healthcheck(ctx context.Context, getenv func(string) string, out io.Writer) int {
	url, err := healthURL(listenAddr(getenv))
	if err != nil {
		fmt.Fprintf(out, "healthcheck: %v\n", err)
		return 1
	}
	return runHealthcheck(ctx, url, out)
}

// healthURL is the /healthz URL of a server listening on listen.
func healthURL(listen string) (string, error) {
	port, err := listenPort(listen)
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
