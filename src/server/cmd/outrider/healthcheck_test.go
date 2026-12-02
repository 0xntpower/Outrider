package main

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRunHealthcheck(t *testing.T) {
	answering := func(status int, body string) string {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(status)
			io.WriteString(w, body)
		}))
		t.Cleanup(srv.Close)
		return srv.URL + "/healthz"
	}
	closed := httptest.NewServer(http.NotFoundHandler())
	closedURL := closed.URL + "/healthz"
	closed.Close()

	cases := []struct {
		name     string
		url      string
		wantCode int
		wantOut  string
	}{
		{"200 passes", answering(http.StatusOK, `{"status":"ok"}`), 0, `{"status":"ok"}`},
		{"500 fails", answering(http.StatusInternalServerError, "down"), 1, ""},
		{"closed port fails", closedURL, 1, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			if got := runHealthcheck(t.Context(), tc.url, &out); got != tc.wantCode {
				t.Fatalf("exit = %d, want %d, output %q", got, tc.wantCode, out.String())
			}
			if tc.wantOut != "" && out.String() != tc.wantOut {
				t.Fatalf("out = %q, want %q", out.String(), tc.wantOut)
			}
		})
	}
}

func TestHealthURL(t *testing.T) {
	cases := []struct {
		listen string
		want   string
	}{
		{":8730", "http://127.0.0.1:8730/healthz"},
		{":9000", "http://127.0.0.1:9000/healthz"},
		{"0.0.0.0:9000", "http://127.0.0.1:9000/healthz"},
	}
	for _, tc := range cases {
		got, err := healthURL(tc.listen)
		if err != nil {
			t.Fatalf("healthURL(%q): %v", tc.listen, err)
		}
		if got != tc.want {
			t.Fatalf("healthURL(%q) = %q, want %q", tc.listen, got, tc.want)
		}
	}
}

func TestHealthURLRejectsABadListenAddress(t *testing.T) {
	for _, listen := range []string{"8730", ":http", ":0", ":65536", "host:"} {
		if got, err := healthURL(listen); err == nil {
			t.Fatalf("healthURL(%q) = %q, want an error", listen, got)
		}
	}
}

func TestHealthcheckExitsOneOnABadListenAddress(t *testing.T) {
	getenv := func(string) string { return "not-an-address" }
	var out bytes.Buffer
	if got := healthcheck(t.Context(), getenv, &out); got != 1 {
		t.Fatalf("exit = %d, want 1", got)
	}
}
