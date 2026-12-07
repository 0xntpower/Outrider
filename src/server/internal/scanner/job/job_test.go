package job_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"outrider/internal/scanner/job"
)

func TestLevelAndStateText(t *testing.T) {
	levels := map[string]job.Level{"safe": job.Safe, "attack": job.Attack}
	for name, want := range levels {
		got, err := job.ParseLevel(name)
		if err != nil {
			t.Fatalf("ParseLevel(%q): %v", name, err)
		}
		if got != want || got.String() != name {
			t.Fatalf("ParseLevel(%q) = %v, want %v", name, got, want)
		}
		text, err := got.MarshalText()
		if err != nil || string(text) != name {
			t.Fatalf("MarshalText() = %q, %v, want %q", text, err, name)
		}
		var back job.Level
		if err := back.UnmarshalText(text); err != nil || back != want {
			t.Fatalf("UnmarshalText(%q) = %v, %v, want %v", text, back, err, want)
		}
	}
	for _, bad := range []string{"", "Safe", "active"} {
		if _, err := job.ParseLevel(bad); err == nil {
			t.Fatalf("ParseLevel(%q) succeeded", bad)
		}
	}
	var level job.Level
	if _, err := level.MarshalText(); err == nil {
		t.Fatal("MarshalText of the unset level succeeded")
	}

	states := map[string]job.State{
		"running":   job.Running,
		"completed": job.Completed,
		"failed":    job.Failed,
		"cancelled": job.Cancelled,
		"timed_out": job.TimedOut,
	}
	for name, want := range states {
		if got := want.String(); got != name {
			t.Fatalf("String() = %q, want %q", got, name)
		}
		text, err := want.MarshalText()
		if err != nil || string(text) != name {
			t.Fatalf("MarshalText() = %q, %v, want %q", text, err, name)
		}
		var back job.State
		if err := back.UnmarshalText(text); err != nil || back != want {
			t.Fatalf("UnmarshalText(%q) = %v, %v, want %v", text, back, err, want)
		}
		if got := want.Terminal(); got != (want != job.Running) {
			t.Fatalf("%v.Terminal() = %v", want, got)
		}
	}
	var state job.State
	if err := state.UnmarshalText([]byte("done")); err == nil {
		t.Fatal(`UnmarshalText("done") succeeded`)
	}
	if _, err := state.MarshalText(); err == nil {
		t.Fatal("MarshalText of the unset state succeeded")
	}
	if state.Terminal() {
		t.Fatal("the unset state is terminal")
	}
	if !job.TimedOut.Terminal() || job.Running.Terminal() {
		t.Fatal("TimedOut must be terminal and Running must not")
	}
}

const secret = "s3ss10n-t0ken"

func sessionHeaders() job.Headers {
	return job.Headers{
		{Name: "Cookie", Value: "sid=" + secret},
		{Name: "Authorization", Value: "Bearer " + secret},
	}
}

func TestHeadersNeverShowValues(t *testing.T) {
	headers := sessionHeaders()
	secretHex := hex.EncodeToString([]byte(secret))
	leaks := func(out string) bool {
		return strings.Contains(out, secret) || strings.Contains(strings.ToLower(out), secretHex)
	}

	named := map[string]string{
		"Sprint(header)": fmt.Sprint(headers[0]),
		"%v %+v":         fmt.Sprintf("%v %+v", headers, headers),
	}
	for what, out := range named {
		if !strings.Contains(out, "Cookie") || leaks(out) {
			t.Fatalf("%s = %q, want the names without the values", what, out)
		}
	}

	values := map[string]any{
		"header":         headers[0],
		"header pointer": &headers[0],
		"headers":        headers,
		"job":            job.Job{ID: "7-zap", Headers: headers},
		"job pointer":    &job.Job{ID: "7-zap", Headers: headers},
	}
	for what, v := range values {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d"} {
			if out := fmt.Sprintf(verb, v); leaks(out) {
				t.Fatalf("%s with %s shows a value: %s", what, verb, out)
			}
		}
	}

	var buf bytes.Buffer
	handlers := map[string]slog.Handler{
		"json": slog.NewJSONHandler(&buf, nil),
		"text": slog.NewTextHandler(&buf, nil),
	}
	for name, h := range handlers {
		buf.Reset()
		slog.New(h).InfoContext(t.Context(), "job",
			"headers", headers,
			"header", headers[0],
			"job", job.Job{ID: "7-zap", Level: job.Safe, Headers: headers},
		)
		out := buf.String()
		if !strings.Contains(out, "Cookie") || !strings.Contains(out, "Authorization") || leaks(out) {
			t.Fatalf("%s log line = %s, want the names without the values", name, out)
		}
	}
}

func TestValidateHeadersRejectsInjection(t *testing.T) {
	eleven := make(job.Headers, 0, 11)
	for i := range 11 {
		eleven = append(eleven, job.Header{Name: "X-Session-" + strconv.Itoa(i), Value: "v"})
	}
	ten := eleven[:10]
	accepted := map[string]job.Headers{
		"none":                    nil,
		"cookie and bearer token": {{Name: "Cookie", Value: "a=b, c=d"}, {Name: "Authorization", Value: "Bearer x"}},
		"ten headers":             ten,
		"value of 8 KiB":          {{Name: "Cookie", Value: strings.Repeat("a", 8*1024)}},
		"token punctuation":       {{Name: "X-Api_Key.v2!$%&*+^|~", Value: "x"}},
		"quote and ampersand":     {{Name: "Cookie", Value: "a='x'&b=\"y\""}},
		"names that differ":       {{Name: "Cookie", Value: "a=b"}, {Name: "X-Cookie", Value: "a=b"}},
	}
	for name, h := range accepted {
		if err := job.ValidateHeaders(h); err != nil {
			t.Fatalf("%s: ValidateHeaders: %v", name, err)
		}
	}

	good := job.Header{Name: "Cookie", Value: "a=b"}
	refused := []struct {
		name     string
		headers  job.Headers
		position int
		says     string
	}{
		{"empty name", job.Headers{good, {Name: "", Value: "tok3n"}}, 2, "enter its name"},
		{"space in name", job.Headers{{Name: "X Session", Value: "tok3n"}}, 1, "use only letters, digits and !$%&*+-.^_|~ in its name"},
		{"colon in name", job.Headers{good, {Name: "Authorization: Bearer tok3n", Value: ""}}, 2, "use only letters, digits and !$%&*+-.^_|~ in its name"},
		{"non-ASCII name", job.Headers{{Name: "X-Sessión", Value: "tok3n"}}, 1, "use only letters, digits and !$%&*+-.^_|~ in its name"},
		{"CR in value", job.Headers{good, {Name: "X-Two", Value: "b"}, {Name: "X-Three", Value: "tok3n\rX: y"}}, 3, "remove CR, LF, NUL and any other control character from its value"},
		{"LF in value", job.Headers{{Name: "Cookie", Value: "tok3n\nSet-Cookie: y"}}, 1, "remove CR, LF, NUL and any other control character from its value"},
		{"NUL in value", job.Headers{good, {Name: "Cookie", Value: "tok3n\x00"}}, 2, "remove CR, LF, NUL and any other control character from its value"},
		{"more than 10 headers", eleven, 11, "remove it and those after it, since a session holds at most 10"},
		{"value over 8 KiB", job.Headers{{Name: "Cookie", Value: "tok3n" + strings.Repeat("a", 8*1024)}}, 1, "shorten its value to 8 KiB or less"},
		// nuclei cuts a header at its first #, reads ' and ` in a name as
		// quotes, and sends one header of each name.
		{"# in value", job.Headers{good, {Name: "Cookie2", Value: "a=tok3n#frag"}}, 2, "remove the # from its value, since nuclei cuts a header there"},
		{"# in name", job.Headers{{Name: "X-A#B", Value: "tok3n"}}, 1, "use only letters, digits and !$%&*+-.^_|~ in its name"},
		{"' in name", job.Headers{{Name: "X-A'B", Value: "tok3n"}}, 1, "use only letters, digits and !$%&*+-.^_|~ in its name"},
		{"` in name", job.Headers{good, {Name: "X-A`B", Value: "tok3n"}}, 2, "use only letters, digits and !$%&*+-.^_|~ in its name"},
		{"repeated name", job.Headers{good, {Name: "Cookie", Value: "tok3n"}}, 2, "remove it or rename it, since header 1 has the same name"},
		{"repeated name in another case", job.Headers{good, {Name: "X-Token", Value: "x"}, {Name: "cookie", Value: "tok3n"}}, 3, "remove it or rename it, since header 1 has the same name"},
	}
	for _, c := range refused {
		t.Run(c.name, func(t *testing.T) {
			err := job.ValidateHeaders(c.headers)
			if err == nil {
				t.Fatal("ValidateHeaders succeeded")
			}
			if want := "header " + strconv.Itoa(c.position) + ": " + c.says; err.Error() != want {
				t.Fatalf("error %q, want %q", err, want)
			}
			if strings.Contains(err.Error(), "tok3n") {
				t.Fatalf("error %q shows the session", err)
			}
		})
	}
}

// ParseStartURL is the one check every adapter puts a start URL through, so
// the URL a site stores and the URL each scanner takes cannot disagree.
func TestParseStartURL(t *testing.T) {
	// Each comes back as url.Parse reads it, untouched, so each adapter
	// builds its tool's input from it as before.
	for _, raw := range []string{
		"https://site.example/",
		"http://site.example:8080/x?y=1",
		"https://Site.Example.:443/",
		"https://testtarget/",
		"https://xn--caf-dma.example/",
		"https://a.example:08443/",
		"https://203.0.113.7/",
		"https://[2001:db8::1]:8443/x",
		"https://[::ffff:203.0.113.7]/",
	} {
		u, err := job.ParseStartURL(raw)
		if err != nil {
			t.Errorf("ParseStartURL(%q): %v", raw, err)
			continue
		}
		if u.String() != raw {
			t.Errorf("ParseStartURL(%q) = %q, want it untouched", raw, u)
		}
	}
	// testssl.sh takes each host as a word of its command line, so a host
	// that is neither a DNS name nor an IP address could pass it an option.
	for _, raw := range []string{
		"",
		"ftp://site.example/",
		"site.example",
		"https:///path",
		"https:site.example",
		"https://%zz/",
		"https://-ol/",
		"https://a$b.example/",
		"https://a_b.example/",
		"https://a,b.example/",
		"https://site..example/",
		"https://café.example/",
		"https://" + strings.Repeat("a", 64) + ".example/",
		"https://" + strings.Repeat("a.", 127) + "aa/",
		"https://[fe80::1%25eth0]/",
		"https://site.example:0/",
		"https://site.example:65536/",
	} {
		if u, err := job.ParseStartURL(raw); err == nil {
			t.Errorf("ParseStartURL accepted %q as %q", raw, u)
		}
	}
}

// LogoutPath is the one pattern every adapter keeps a session job off, so no
// scan with a session asks for the path that ends it. It reads a path alone,
// as feroxbuster's words and the contract's request log give one, and a whole
// URL, as ZAP's context and katana's crawl test one.
func TestLogoutPath(t *testing.T) {
	for _, p := range []string{
		"/logout",
		"/Account/LogOut",
		"/auth/sign-out?next=/",
		"/logout.php",
		"/log-out",
		"/log_out",
		"/logoff",
		"/signout",
		"/sign_out",
		"/SIGNOFF",
		"/logout/",
		"/user/logout#top",
		"//a//logout",
		"https://site.example/logout",
		"https://site.example:8443/a/b/Logoff.aspx?x=1",
		// A segment that holds one of the words. The match is on any
		// substring, by choice, so a few names that only hold one by chance
		// match too, as /log_output and /catalogoffers do.
		"/admin_logout",
		"/dologout",
		"/wiki/Special:UserLogout",
		"/signout-oidc",
		"/logout_redirect.do?sysparm_url=/",
		"/lat_signout",
		"/.bash_logout",
		"/logouts",
		"/log_output",
		"/catalogoffers",
		// A query parameter whose value is one of the words.
		"/index.php?action=logout",
		"/forum/ucp.php?mode=logout&sid=1",
		"/x?a=1&do=sign-out",
		"https://site.example?action=LogOff",
		"https://site.example/?a=1&b=signoff#top",
	} {
		if !job.LogoutPath.MatchString(p) {
			t.Errorf("LogoutPath does not match %q", p)
		}
	}
	for _, p := range []string{
		"/blog/outdoors",
		"/catalog/offers",
		"/signup",
		"/",
		"/login",
		"/log/out",
		"/home?next=/logout",
		"/x?next=logout.php",
		"/x?action=logouts",
		"/x?logout=1",
		"/x#logout",
		"https://logout.example/",
		"https://signout.example/home?a=b",
	} {
		if job.LogoutPath.MatchString(p) {
			t.Errorf("LogoutPath matches %q", p)
		}
	}
}

// LogsOut reads a URL's path and query as the site does, percent-decoded, so
// a logout word escaped in the URL is still one. The query decodes one
// &-separated piece at a time, so a bad escape in one parameter leaves a
// logout value in another a match.
func TestLogsOut(t *testing.T) {
	for raw, want := range map[string]bool{
		"https://site.example/logout":                          true,
		"https://site.example/%6Cogout":                        true,
		"https://site.example/release-sign%6Fff/":              true,
		"https://site.example/sign%2Dout?q=%zz":                true,
		"https://site.example/index.php?action=log%6Fut":       true,
		"https://site.example/index.php?action=log%6Fut&x=%zz": true,
		"https://site.example/a?x=1":                           false,
		"https://site.example/home?next=%2Flogout":             false,
		"https://logout.example/":                              false,
	} {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatalf("parse %q: %v", raw, err)
		}
		if got := job.LogsOut(u); got != want {
			t.Errorf("LogsOut(%q) = %v, want %v", raw, got, want)
		}
	}
}

// A job's final status carries what its scanner saw of the site besides its
// findings, under the names the server and the contract test read. A status
// without observations carries no observed key, and observations carry only
// what the scanner counted or saw.
func TestStatusObservationsRoundTrip(t *testing.T) {
	sum := strings.Repeat("0f", 32)
	s := job.Status{
		JobID: "7-testssl",
		State: job.Completed,
		Observed: &job.Observations{
			Answers:      &job.Answers{Total: 120, Blocked: 3},
			Certificates: []job.Certificate{{Host: "site.example", Port: 443, SHA256: sum}},
		},
		UpdatedAt: time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC),
	}
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	want := `{"job_id":"7-testssl","state":"completed",` +
		`"observed":{"answers":{"total":120,"blocked":3},"certificates":[{"host":"site.example","port":443,"sha256":"` + sum + `"}]},` +
		`"updated_at":"2026-12-07T12:00:00Z"}`
	if string(b) != want {
		t.Fatalf("status JSON = %s, want %s", b, want)
	}
	var back job.Status
	if err := json.Unmarshal(b, &back); err != nil || !reflect.DeepEqual(back, s) {
		t.Fatalf("Unmarshal = %+v, %v, want %+v", back, err, s)
	}

	for what, c := range map[string]struct {
		observed *job.Observations
		want     string
	}{
		"no observations":   {nil, `{"job_id":"7-testssl","state":"completed","updated_at":"2026-12-07T12:00:00Z"}`},
		"nothing observed":  {&job.Observations{}, `{"job_id":"7-testssl","state":"completed","observed":{},"updated_at":"2026-12-07T12:00:00Z"}`},
		"answers alone":     {&job.Observations{Answers: &job.Answers{}}, `"observed":{"answers":{"total":0,"blocked":0}}`},
		"certificates only": {&job.Observations{Certificates: s.Observed.Certificates}, `"observed":{"certificates":[{`},
	} {
		s.Observed = c.observed
		b, err := json.Marshal(s)
		if err != nil {
			t.Fatalf("%s: Marshal: %v", what, err)
		}
		if !strings.Contains(string(b), c.want) {
			t.Errorf("%s: status JSON = %s, want it to hold %s", what, b, c.want)
		}
	}
}

// A scanner that counts its requests, as feroxbuster does from its
// statistics, carries every request and those that got no answer beside its
// answers. A status that counts neither, ZAP's or an older runner's, writes
// neither and reads back as counting none, so its JSON and its counts are as
// they were before the two counts existed.
func TestAnswersCarryTheRequestCountsWhenCounted(t *testing.T) {
	counted := job.Answers{Total: 1, Requests: 1200, Unanswered: 1164}
	b, err := json.Marshal(counted)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	if want := `{"total":1,"blocked":0,"requests":1200,"unanswered":1164}`; string(b) != want {
		t.Fatalf("answers JSON = %s, want %s", b, want)
	}
	var back job.Answers
	if err := json.Unmarshal(b, &back); err != nil || back != counted {
		t.Fatalf("Unmarshal = %+v, %v, want %+v", back, err, counted)
	}

	const older = `{"job_id":"7-zap","state":"completed","observed":{"answers":{"total":120,"blocked":3}},` +
		`"updated_at":"2026-12-07T12:00:00Z"}`
	var s job.Status
	if err := json.Unmarshal([]byte(older), &s); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if s.Observed == nil || s.Observed.Answers == nil || *s.Observed.Answers != (job.Answers{Total: 120, Blocked: 3}) {
		t.Fatalf("an older status reads as %+v, want 120 answers, 3 blocked and no request counts", s.Observed)
	}
	if b, err := json.Marshal(s); err != nil || string(b) != older {
		t.Fatalf("an older status writes back as %s, %v, want %s", b, err, older)
	}
}

// Proxy is the egress address every scanner sends through, which each passes
// to its tool in a shape of its own, so it must be http://host:port and
// nothing more. A comma in the host would split it into a list for nuclei.
func TestProxyAddress(t *testing.T) {
	for proxy, want := range map[string][2]string{
		"http://outrider-egress:3128":  {"outrider-egress", "3128"},
		"http://outrider-egress:3128/": {"outrider-egress", "3128"},
		"http://10.233.0.2:3128":       {"10.233.0.2", "3128"},
		"http://[fd00::2]:3128":        {"fd00::2", "3128"},
	} {
		host, port, err := job.Job{Proxy: proxy}.ProxyAddress()
		if err != nil || host != want[0] || port != want[1] {
			t.Errorf("ProxyAddress of %q = %q, %q, %v, want %q", proxy, host, port, err, want)
		}
	}
	for _, proxy := range []string{
		"",
		"outrider-egress:3128",
		"http://outrider-egress",
		"https://outrider-egress:3128",
		"socks5://outrider-egress:1080",
		"http://:3128",
		"http://a,b:3128",
		"http://outrider egress:3128",
		"http://user:pass@outrider-egress:3128",
		"http://outrider-egress:3128/path",
		"http://outrider-egress:3128?x=1",
		"http://outrider-egress:3128#x",
		"http://outrider-egress:http",
	} {
		if host, port, err := (job.Job{Proxy: proxy}).ProxyAddress(); err == nil {
			t.Errorf("ProxyAddress accepted %q as %q, %q", proxy, host, port)
		}
	}
}
