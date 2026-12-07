package egress_test

import (
	"bufio"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"outrider/internal/egress"
)

// blockFixture reads testdata/blocks/<name>.http, a recorded answer: its
// status line, headers and body.
func blockFixture(t *testing.T, name string) (int, http.Header, []byte) {
	t.Helper()
	f, err := os.Open(filepath.Join("testdata", "blocks", name+".http"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	resp, err := http.ReadResponse(bufio.NewReader(f), nil)
	if err != nil {
		t.Fatalf("read fixture %s: %v", name, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read fixture %s: %v", name, err)
	}
	return resp.StatusCode, resp.Header, body
}

func TestClassifyBlock(t *testing.T) {
	challenge := http.Header{"Cf-Mitigated": {"challenge"}}
	cloudflare := http.Header{"Server": {"cloudflare"}, "Cf-Ray": {"0123456789abcdef-AMS"}}
	cases := []struct {
		name    string
		status  int
		header  http.Header
		body    string
		fixture string
		want    string
	}{
		{name: "challenge header on any status", status: http.StatusOK, header: challenge, body: "<html></html>", want: "cloudflare challenge"},
		{name: "recorded managed challenge", fixture: "cloudflare-challenge", want: "cloudflare challenge"},
		{name: "recorded 1020 block page", fixture: "cloudflare-1020", want: "403 with a Cloudflare block page"},
		{
			name: "Cloudflare 1015 rate limit", status: http.StatusTooManyRequests, header: cloudflare,
			body: `<div id="cf-error-details" class="p-0"><h1><span class="cf-error-code">1015</span></h1><h2>You are being rate limited</h2></div>`,
			want: "429 with a Cloudflare block page",
		},
		{
			name: "Akamai", status: http.StatusForbidden,
			body: "<HTML><HEAD><TITLE>Access Denied</TITLE></HEAD><BODY><H1>Access Denied</H1>You don't have permission to access this server.<P>Reference #18.5f2e1c17.1764590400.2a3b4c5d</BODY></HTML>",
			want: "403 with an Akamai block page",
		},
		{
			name: "Akamai, written in entities as it serves the page", status: http.StatusForbidden,
			body: "<HTML><HEAD><TITLE>Access Denied</TITLE></HEAD><BODY><H1>Access Denied</H1>Reference&#32;&#35;18&#46;5f2e1c17&#46;1764590400&#46;2a3b4c5d</BODY></HTML>",
			want: "403 with an Akamai block page",
		},
		{
			name: "Imperva", status: http.StatusForbidden,
			body: `<html><body>Request unsuccessful. Incapsula incident ID: 1234000560012345678-12345678901234567</body></html>`,
			want: "403 with an Imperva block page",
		},
		{
			name: "Sucuri", status: http.StatusForbidden,
			body: `<html><head><title>Sucuri WebSite Firewall - Access Denied</title></head><body></body></html>`,
			want: "403 with a Sucuri block page",
		},
		{
			name: "hCaptcha on a 403", status: http.StatusForbidden,
			body: `<script src="https://js.hcaptcha.com/1/api.js" async defer></script>`,
			want: "403 with a captcha",
		},
		{
			name: "reCAPTCHA on a 429", status: http.StatusTooManyRequests,
			body: `<form><div class="g-recaptcha" data-sitekey="site-key"></div></form>`,
			want: "429 with a captcha",
		},
		{
			name: "DataDome captcha on a 503", status: http.StatusServiceUnavailable,
			body: `<script src="https://ct.captcha-delivery.com/c.js"></script>`,
			want: "503 with a captcha",
		},
		{name: "a page", status: http.StatusOK, body: "<html><body>hello</body></html>"},
		{name: "a login form with a captcha", status: http.StatusOK, body: `<div class="g-recaptcha" data-sitekey="site-key"></div>`},
		{name: "a redirect to the login page", status: http.StatusFound, header: http.Header{"Location": {"/login"}}},
		{name: "not found", status: http.StatusNotFound, body: "Not Found"},
		{name: "a bare 403", status: http.StatusForbidden, body: "Forbidden"},
		{name: "the origin's own 403 behind Cloudflare", status: http.StatusForbidden, header: cloudflare, body: "<h1>Forbidden</h1>"},
		{name: "a server error", status: http.StatusInternalServerError, body: "Internal Server Error"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			status, header, body := c.status, c.header, []byte(c.body)
			if c.fixture != "" {
				status, header, body = blockFixture(t, c.fixture)
			}
			if header == nil {
				header = http.Header{}
			}
			blocked, why := egress.ClassifyBlock(status, header, body)
			if blocked != (c.want != "") || why != c.want {
				t.Fatalf("ClassifyBlock = %v, %q, want %v, %q", blocked, why, c.want != "", c.want)
			}
		})
	}
}
