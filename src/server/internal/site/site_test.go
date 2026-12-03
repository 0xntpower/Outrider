package site_test

import (
	"slices"
	"strings"
	"testing"
	"time"

	"outrider/internal/scanner/job"
	"outrider/internal/scanner/nuclei"
	"outrider/internal/scanner/testssl"
	"outrider/internal/scanner/zap"
	"outrider/internal/site"
)

// accepted are URLs ParseURL takes, each with the form it stores.
var accepted = []struct{ raw, want string }{
	{"https://Example.com", "https://example.com/"},
	{"http://a.example:8080/x", "http://a.example:8080/x"},
	{"  https://example.com/path?q=1  ", "https://example.com/path?q=1"},
	{"HTTPS://EXAMPLE.COM./", "https://example.com/"},
	{"https://example.com:443/", "https://example.com/"},
	{"http://example.com:80/a?b=c", "http://example.com/a?b=c"},
	{"https://example.com:0443", "https://example.com/"},
	{"https://example.com:80/", "https://example.com:80/"},
	{"http://example.com:443/", "http://example.com:443/"},
	{"https://example.com?x=1", "https://example.com/?x=1"},
	{"https://example.com/a b", "https://example.com/a%20b"},
	// url.Parse keeps a query as it came, so ParseURL escapes what RFC 3986
	// does not allow in one.
	{"https://example.com/?q=a b", "https://example.com/?q=a%20b"},
	{"https://example.com/?q=é", "https://example.com/?q=%C3%A9"},
	{"https://example.com/?a={1}&b=%zz&c=%41&d=(x)*", "https://example.com/?a=%7B1%7D&b=%25zz&c=%41&d=(x)*"},
	{"https://example.com/?q=50%", "https://example.com/?q=50%25"},
	{"https://example.com/?", "https://example.com/?"},
	{"https://xn--caf-dma.example/", "https://xn--caf-dma.example/"},
	{"https://intranet/", "https://intranet/"},
	{"https://203.0.113.7:8443/", "https://203.0.113.7:8443/"},
	{"https://[2001:DB8::1]/", "https://[2001:db8::1]/"},
	{"http://[2001:db8:0:0::1]:8080/x", "http://[2001:db8::1]:8080/x"},
	{"https://[2001:db8::1]:443/", "https://[2001:db8::1]/"},
	{"https://[::ffff:203.0.113.7]/", "https://[::ffff:203.0.113.7]/"},
}

func TestParseURL(t *testing.T) {
	for _, tc := range accepted {
		got, err := site.ParseURL(tc.raw)
		if err != nil {
			t.Errorf("ParseURL(%q): %v", tc.raw, err)
			continue
		}
		if got != tc.want {
			t.Errorf("ParseURL(%q) = %q, want %q", tc.raw, got, tc.want)
		}
		// The owner's edit form sends the stored URLs back, so they must
		// parse to themselves.
		if again, err := site.ParseURL(got); err != nil || again != got {
			t.Errorf("ParseURL(%q) = %q, %v, want it unchanged", got, again, err)
		}
	}

	refused := []struct{ raw, want string }{
		{"", "empty"},
		{"   ", "empty"},
		{"ftp://example.com/", "http:// or https://"},
		{"example.com", "http:// or https://"},
		{"javascript:alert(1)", "http:// or https://"},
		{"https:///path", "no host"},
		{"https:example.com", "no host"},
		{"https://user:secret@example.com/", "user name or password"},
		{"https://@example.com/", "user name or password"},
		{"https://example.com/#top", "fragment"},
		{"https://example.com/#", "fragment"},
		{"https://café.example/", "xn--"},
		{"https://caf%C3%A9.example/", "xn--"},
		{"https://exa_mple.com/", "not a DNS name or an IP address"},
		{"https://-example.com/", "not a DNS name or an IP address"},
		{"https://example..com/", "not a DNS name or an IP address"},
		{"https://example.com../", "not a DNS name or an IP address"},
		{"https://a!b.example/", "not a DNS name or an IP address"},
		{"https://" + strings.Repeat("a", 64) + ".example/", "not a DNS name or an IP address"},
		{"https://" + strings.Repeat("a.", 127) + "aa/", "not a DNS name or an IP address"},
		{"https://[fe80::1%25eth0]/", "zone"},
		{"https://example.com:0/", "port"},
		{"https://example.com:70000/", "port"},
		{"https://exa mple.com/", "not a valid URL"},
		{"https://example.com:x/", "not a valid URL"},
		{"https://exa\nmple.com/", "not a valid URL"},
	}
	for _, tc := range refused {
		got, err := site.ParseURL(tc.raw)
		if err == nil {
			t.Errorf("ParseURL(%q) = %q, want an error", tc.raw, got)
			continue
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("ParseURL(%q) error %q does not say %q", tc.raw, err, tc.want)
		}
	}
}

// TestParsedURLsPassTheScanners runs every URL ParseURL accepts through the
// start URL and host checks of each scanner's adapter, so a site can never
// hold a URL a scan's job would be refused for.
func TestParsedURLsPassTheScanners(t *testing.T) {
	for _, tc := range accepted {
		u, err := site.ParseURL(tc.raw)
		if err != nil {
			t.Fatalf("ParseURL(%q): %v", tc.raw, err)
		}
		j := job.Job{
			ID:       "1-check",
			ScanID:   1,
			Scanner:  "check",
			Level:    job.Safe,
			URLs:     []string{u},
			Proxy:    "http://outrider-egress:3128",
			Deadline: time.Now().Add(time.Hour),
			Rate:     job.Rate{RequestsPerSecond: 5, Concurrency: 2},
		}
		if _, err := zap.Plan(j, t.TempDir()); err != nil {
			t.Errorf("ZAP refuses %q: %v", u, err)
		}
		if _, err := nuclei.New().Command(t.Context(), j, t.TempDir()); err != nil {
			t.Errorf("nuclei refuses %q: %v", u, err)
		}
		if _, err := testssl.New().Command(t.Context(), j, t.TempDir()); err != nil {
			t.Errorf("testssl.sh refuses %q: %v", u, err)
		}
	}
}

func TestHosts(t *testing.T) {
	got := site.Hosts([]string{
		"https://www.example.com/",
		"http://example.com:8080/a",
		"https://example.com/b",
		"https://[2001:db8::1]:8443/",
		"https://203.0.113.7/",
	})
	want := []string{"2001:db8::1", "203.0.113.7", "example.com", "www.example.com"}
	if !slices.Equal(got, want) {
		t.Fatalf("Hosts = %q, want %q", got, want)
	}
	if got := site.Hosts(nil); got == nil || len(got) != 0 {
		t.Fatalf("Hosts(nil) = %#v, want an empty list", got)
	}
}
