package httpguard_test

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"outrider/internal/platform/httpguard"
)

const (
	tailnet = "outrider.example.ts.net:8730"
	// reachedBody is what next writes, so a body holding it proves the guard
	// passed the request on.
	reachedBody = "reached"
	// loopbackHost is a Host the guard always admits.
	loopbackHost = "127.0.0.1:8730"
)

// next answers every request it gets with reachedBody.
var next = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
	w.Write([]byte(reachedBody))
})

func guard(t *testing.T, hosts string) http.Handler {
	t.Helper()
	allowed, err := httpguard.ParseHosts(hosts)
	if err != nil {
		t.Fatalf("ParseHosts(%q): %v", hosts, err)
	}
	return httpguard.Middleware(allowed, next)
}

// wantAnswer checks that rec is next's answer, or the guard's refusal with
// status want and nothing of next's.
func wantAnswer(t *testing.T, rec *httptest.ResponseRecorder, want int) {
	t.Helper()
	if rec.Code != want {
		t.Fatalf("status = %d, want %d (body %q)", rec.Code, want, rec.Body.String())
	}
	if want == http.StatusOK {
		if rec.Body.String() != reachedBody {
			t.Fatalf("body = %q, want next's %q", rec.Body.String(), reachedBody)
		}
		return
	}
	if body := rec.Body.String(); body != http.StatusText(want)+"\n" {
		t.Fatalf("refusal body = %q, want the status text alone", body)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
		t.Fatalf("refusal Content-Type = %q, want text/plain", ct)
	}
}

func TestHostAllowlist(t *testing.T) {
	cases := []struct {
		hosts string // OUTRIDER_HOSTS
		host  string // the request's Host header
		want  int
	}{
		// Loopback passes on any port or none, whatever OUTRIDER_HOSTS holds.
		{"", "127.0.0.1", http.StatusOK},
		{"", "127.0.0.1:8730", http.StatusOK},
		{"", "127.0.0.1:1", http.StatusOK},
		{"", "localhost", http.StatusOK},
		{"", "localhost:9000", http.StatusOK},
		{"", "LocalHost:8730", http.StatusOK},
		{"", "[::1]", http.StatusOK},
		{"", "[::1]:8730", http.StatusOK},
		{"", "[0:0:0:0:0:0:0:1]:8730", http.StatusOK},
		{tailnet, "127.0.0.1:8730", http.StatusOK},
		{tailnet, "localhost:8730", http.StatusOK},
		{tailnet, "[::1]:8730", http.StatusOK},

		// Anything else needs an entry.
		{"", "evil.example:8730", http.StatusForbidden},
		{"", "evil.example", http.StatusForbidden},
		{tailnet, "evil.example:8730", http.StatusForbidden},
		{"", "127.0.0.2:8730", http.StatusForbidden},
		{"", "127.0.0.1.evil.example:8730", http.StatusForbidden},
		{"", "localhost.evil.example:8730", http.StatusForbidden},
		{"", "outrider.example.ts.net:8730", http.StatusForbidden},

		// An entry with a port admits that exact host and port.
		{tailnet, tailnet, http.StatusOK},
		{tailnet, "OUTRIDER.example.TS.NET:8730", http.StatusOK},
		{"Outrider.Example.ts.net:8730", tailnet, http.StatusOK},
		{tailnet, "outrider.example.ts.net:8731", http.StatusForbidden},
		{tailnet, "x.outrider.example.ts.net:8730", http.StatusForbidden},
		// A Host without a port, which is what a browser sends on its
		// scheme's default port, matches only an entry without a port.
		{tailnet, "outrider.example.ts.net", http.StatusForbidden},
		{"outrider.example.ts.net:443", "outrider.example.ts.net", http.StatusForbidden},

		// An entry without a port admits its host on any port or none.
		{"outrider", "outrider:8730", http.StatusOK},
		{"outrider", "outrider:1", http.StatusOK},
		{"outrider", "outrider", http.StatusOK},
		{"outrider", "outrider.example:8730", http.StatusForbidden},

		// Every entry of a list counts.
		{"a.example, outrider:8730", "a.example:443", http.StatusOK},
		{"a.example, outrider:8730", "outrider:8730", http.StatusOK},
		{"a.example, outrider:8730", "outrider:9000", http.StatusForbidden},

		// An entry's port and a Host's port compare as numbers.
		{"a.example:08730", "a.example:8730", http.StatusOK},
		{"a.example:8730", "a.example:08730", http.StatusOK},

		// IPv6 addresses compare as addresses.
		{"[fd7a:115c:a1e0::1]:8730", "[FD7A:115C:A1E0:0:0:0:0:1]:8730", http.StatusOK},
		{"[fd7a:115c:a1e0::1]", "[fd7a:115c:a1e0::1]:1", http.StatusOK},
		{"[fd7a:115c:a1e0::1]:8730", "[fd7a:115c:a1e0::2]:8730", http.StatusForbidden},

		// A Host that is not host or host:port is refused.
		{"", "", http.StatusForbidden},
		{"", "127.0.0.1:", http.StatusForbidden},
		{"", "127.0.0.1:http", http.StatusForbidden},
		{"", "127.0.0.1:0", http.StatusForbidden},
		{"", "127.0.0.1:65536", http.StatusForbidden},
		{"", "::1", http.StatusForbidden},
		{"", "[::1", http.StatusForbidden},
		{"", "[127.0.0.1]:8730", http.StatusForbidden},
		{"outrider", "outrider:8730:8730", http.StatusForbidden},
		{"outrider", "user@outrider:8730", http.StatusForbidden},
	}
	for _, tc := range cases {
		t.Run("Host "+tc.host+" with OUTRIDER_HOSTS "+tc.hosts, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.Host = tc.host
			rec := httptest.NewRecorder()
			guard(t, tc.hosts).ServeHTTP(rec, req)
			wantAnswer(t, rec, tc.want)
		})
	}
}

// request is a request for target from loopback. target goes through the
// parsing a server gives a request line, so an escaped path keeps its RawPath
// as it would on the wire.
func request(method, target, fetchSite, contentType string) *http.Request {
	req := httptest.NewRequest(method, target, strings.NewReader("{}"))
	req.Host = loopbackHost
	if fetchSite != "" {
		req.Header.Set("Sec-Fetch-Site", fetchSite)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	return req
}

func TestStateChangingRequests(t *testing.T) {
	const (
		jsonType = "application/json"
		sites    = "/api/v1/sites"
	)
	type tc struct {
		method, target, fetchSite, contentType string
		want                                   int
	}
	h := guard(t, "")
	check := func(c tc) {
		t.Helper()
		name := c.method + " " + c.target + " Sec-Fetch-Site " + c.fetchSite + " Content-Type " + c.contentType
		t.Run(name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, request(c.method, c.target, c.fetchSite, c.contentType))
			wantAnswer(t, rec, c.want)
		})
	}

	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		// JSON throughout, so a refusal can only be Sec-Fetch-Site's.
		for _, site := range []string{"cross-site", "same-site", "cross-origin"} {
			check(tc{method, sites, site, jsonType, http.StatusForbidden})
		}
		for _, site := range []string{"same-origin", "none", ""} {
			check(tc{method, sites, site, jsonType, http.StatusOK})
		}
	}
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch} {
		for _, ct := range []string{
			"",
			"text/plain",
			"text/plain; charset=utf-8",
			"application/x-www-form-urlencoded",
			"multipart/form-data; boundary=x",
			"application/jsonx",
			"application/json+x",
			"json",
		} {
			check(tc{method, sites, "same-origin", ct, http.StatusUnsupportedMediaType})
			check(tc{method, sites, "", ct, http.StatusUnsupportedMediaType})
		}
		for _, ct := range []string{jsonType, "application/json; charset=utf-8", "Application/JSON"} {
			check(tc{method, sites, "same-origin", ct, http.StatusOK})
		}
	}
	for _, c := range []tc{
		// DELETE carries no body, so it needs no Content-Type.
		{http.MethodDelete, sites + "/1", "same-origin", "", http.StatusOK},
		// Reads pass from anywhere.
		{http.MethodGet, sites, "cross-site", "", http.StatusOK},
		{http.MethodHead, sites, "cross-site", "", http.StatusOK},
		{http.MethodOptions, sites, "cross-site", "", http.StatusOK},
		// Every other method is a write.
		{"PROPFIND", sites, "cross-site", jsonType, http.StatusForbidden},
		// Sec-Fetch-Site is checked before Content-Type.
		{http.MethodPost, sites, "cross-site", "text/plain", http.StatusForbidden},
		// Every path is guarded, so the guard and a router can never disagree
		// on which paths are the API.
		{http.MethodPost, "/", "cross-site", "text/plain", http.StatusForbidden},
		{http.MethodPost, "/x", "cross-site", jsonType, http.StatusForbidden},
		{http.MethodPost, "/apix/v1", "cross-site", "text/plain", http.StatusForbidden},
		{http.MethodPost, "/x", "", "text/plain", http.StatusUnsupportedMediaType},
		{http.MethodPost, "/", "same-origin", jsonType, http.StatusOK},
		{http.MethodPost, "/x", "same-origin", jsonType, http.StatusOK},
		// An escaped slash keeps .. inside one segment for a router, which
		// routes these under /api/, while the decoded path cleans to elsewhere.
		{http.MethodPost, "/api/..%2fx", "cross-site", "text/plain", http.StatusForbidden},
		{http.MethodPost, "/api/%2e%2e%2fx", "cross-site", "text/plain", http.StatusForbidden},
		{http.MethodPost, "/api/v1/sites%2f..%2f..%2f../42", "cross-site", "text/plain", http.StatusForbidden},
		{http.MethodPost, "/api/..%2fx", "", "text/plain", http.StatusUnsupportedMediaType},
		// Other spellings of API paths.
		{http.MethodPost, "/api", "cross-site", jsonType, http.StatusForbidden},
		{http.MethodPost, "/api/", "cross-site", jsonType, http.StatusForbidden},
		{http.MethodPost, "//api/v1/sites", "cross-site", jsonType, http.StatusForbidden},
		{http.MethodPost, "/x/../api/v1/sites", "cross-site", jsonType, http.StatusForbidden},
		{http.MethodPost, "/api/./v1/sites", "", "text/plain", http.StatusUnsupportedMediaType},
	} {
		check(c)
	}
}

func TestParseHostsRejectsJunk(t *testing.T) {
	for _, s := range []string{
		"http://outrider.example.ts.net:8730",
		"outrider.example.ts.net:8730/",
		"outrider.example.ts.net/api",
		"a.example,,b.example",
		"a.example,",
		",",
		" ",
		"a.example:",
		"a.example:http",
		"a.example:0",
		"a.example:65536",
		"a.example:+80",
		"a.example:80:80",
		"::1",
		"fd7a:115c:a1e0::1",
		"[::1",
		"[::1]x",
		"[::1]:",
		"[a.example]:8730",
		"[127.0.0.1]",
		"user@a.example",
		"*.a.example",
		"a example",
	} {
		if got, err := httpguard.ParseHosts(s); err == nil {
			t.Errorf("ParseHosts(%q) = %q, want an error", s, got)
		}
	}
	// A pasted URL is the likeliest mistake, and the error says what is wrong.
	_, err := httpguard.ParseHosts("https://outrider.example.ts.net:8730")
	if err == nil || !strings.Contains(err.Error(), "scheme or a path") {
		t.Fatalf("ParseHosts of a URL: error %v, want one naming the scheme or path", err)
	}
}

func TestParseHostsNormalizes(t *testing.T) {
	cases := []struct{ in, want string }{
		{"", ""},
		{tailnet, tailnet},
		{" Outrider.Example.ts.net:08730 , outrider ", "outrider.example.ts.net:8730,outrider"},
		{"[FD7A:115C:A1E0:0:0:0:0:1]:8730,[::1]", "[fd7a:115c:a1e0::1]:8730,[::1]"},
		{"10.0.0.1:8730,svc_name", "10.0.0.1:8730,svc_name"},
	}
	for _, tc := range cases {
		h, err := httpguard.ParseHosts(tc.in)
		if err != nil {
			t.Fatalf("ParseHosts(%q): %v", tc.in, err)
		}
		if got := h.String(); got != tc.want {
			t.Fatalf("ParseHosts(%q).String() = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// logTo sends the default logger's records at every level to a buffer
// until the test ends.
func logTo(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return &buf
}

func TestEachRefusalIsLoggedOnceAtDebug(t *testing.T) {
	const secret = "s3cret-session"
	buf := logTo(t)
	h := guard(t, "")
	cases := []struct {
		name, host, fetchSite, contentType, reason string
	}{
		{"foreign host", "evil.example:8730", "", "application/json", "host not allowed"},
		{"cross-site write", loopbackHost, "cross-site", "application/json", "cross-site write"},
		{"write that is not JSON", loopbackHost, "same-origin", "text/plain", "write is not json"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			buf.Reset()
			req := request(http.MethodPost, "/api/v1/sites", tc.fetchSite, tc.contentType)
			req.Host = tc.host
			req.Header.Set("Cookie", "session="+secret)
			req.Header.Set("Authorization", "Bearer "+secret)
			h.ServeHTTP(httptest.NewRecorder(), req)

			lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
			if len(lines) != 1 {
				t.Fatalf("%d log lines, want 1: %q", len(lines), buf.String())
			}
			if strings.Contains(buf.String(), secret) {
				t.Fatalf("a header value reached the log: %s", buf.String())
			}
			var rec map[string]any
			if err := json.Unmarshal([]byte(lines[0]), &rec); err != nil {
				t.Fatalf("log line %q: %v", lines[0], err)
			}
			want := map[string]any{
				"level":  "DEBUG",
				"msg":    "request refused",
				"method": http.MethodPost,
				"path":   "/api/v1/sites",
				"reason": tc.reason,
			}
			if tc.host != loopbackHost {
				want["host"] = tc.host
			}
			delete(rec, "time")
			if !maps.Equal(rec, want) {
				keys := slices.Sorted(maps.Keys(rec))
				t.Fatalf("log record = %v (keys %v), want %v", rec, keys, want)
			}
		})
	}

	buf.Reset()
	h.ServeHTTP(httptest.NewRecorder(), request(http.MethodPost, "/api/v1/sites", "same-origin", "application/json"))
	if buf.Len() != 0 {
		t.Fatalf("a request that passed was logged: %s", buf.String())
	}
}
