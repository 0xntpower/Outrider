package report_test

import (
	"strings"
	"testing"
	"time"

	"outrider/internal/finding"
	"outrider/internal/report"
)

var (
	started  = time.Date(2026, 12, 3, 9, 30, 0, 0, time.UTC)
	finished = started.Add(42 * time.Minute)
	made     = finished.Add(5 * time.Minute)
)

// sample is a completed direct Safe scan without a session, by three scanners
// that all completed, with two findings, most severe first.
func sample() report.Report {
	return report.Report{
		SiteName:   "Shop",
		URLs:       []string{"https://shop.example/", "https://shop.example/account"},
		Level:      "safe",
		Route:      "direct",
		Status:     "completed",
		StartedAt:  started,
		FinishedAt: finished,
		Runs: []report.Run{
			{Scanner: "nuclei", Version: "3.4.10", State: "completed"},
			{Scanner: "testssl", Version: "3.2.1", State: "completed"},
			{Scanner: "zap", Version: "2.16.1", State: "completed"},
		},
		Findings: []finding.Stored{
			{
				ID: 2, Fingerprint: strings.Repeat("b", 64),
				Scanner: "nuclei", RuleID: "git-config", Host: "shop.example", Title: "Git config exposed",
				Severity: finding.High, Partial: true, LocationCount: 1,
				Locations: []finding.Location{{
					URL: "https://shop.example/.git/config", Method: "GET",
					Evidence: "[core]\n\trepositoryformatversion = 0",
				}},
			},
			{
				ID: 1, Fingerprint: strings.Repeat("a", 64),
				Scanner: "zap", RuleID: "10038", Host: "shop.example", Title: "Content Security Policy header not set",
				Severity: finding.Medium, Confidence: "high", CWE: 693,
				Description: "The page sets no Content-Security-Policy header.\nBrowsers then apply no policy.",
				Solution:    "Send a Content-Security-Policy header.",
				References:  []string{"https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP"},
				Locations: []finding.Location{
					{URL: "https://shop.example/", Method: "GET"},
					{URL: "https://shop.example/account", Method: "GET", Param: "next"},
				},
				LocationCount: 140,
			},
		},
		OutriderVersion: "0.2.0",
		GeneratedAt:     made,
	}
}

func render(t *testing.T, r report.Report) string {
	t.Helper()
	var b strings.Builder
	if err := report.Render(&b, r); err != nil {
		t.Fatalf("Render: %v", err)
	}
	return b.String()
}

// top is the part of the report before its findings, what a reader sees
// first.
func top(t *testing.T, out string) string {
	t.Helper()
	head, _, ok := strings.Cut(out, `<h2 id="findings">`)
	if !ok {
		t.Fatalf("the report has no findings section:\n%s", out)
	}
	return head
}

// rowOf is the scanners table's row for scanner, from its header cell on.
func rowOf(t *testing.T, html, scanner string) string {
	t.Helper()
	start := strings.Index(html, `<th scope="row">`+scanner+`</th>`)
	if start < 0 {
		t.Fatalf("no row for %s before the findings:\n%s", scanner, html)
	}
	end := strings.Index(html[start:], "</tr>")
	if end < 0 {
		t.Fatalf("the row for %s does not end", scanner)
	}
	return html[start : start+end]
}

func TestRenderIsSelfContained(t *testing.T) {
	const policy = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"
	if report.ContentSecurityPolicy != policy {
		t.Fatalf("ContentSecurityPolicy = %q, want %q", report.ContentSecurityPolicy, policy)
	}
	out := render(t, sample())
	lower := strings.ToLower(out)
	for _, banned := range []string{"<script", "<link", "src=", "@import", "url(", "<iframe", "<object", "<embed"} {
		if strings.Contains(lower, banned) {
			t.Errorf("the report holds %q, which loads or runs something", banned)
		}
	}
	meta := `<meta http-equiv="Content-Security-Policy" content="` + policy + `">`
	csp, style := strings.Index(out, meta), strings.Index(out, "<style>")
	if csp < 0 || style < 0 || csp > style {
		t.Errorf("the report must declare %s ahead of its inline <style>:\n%s", meta, out)
	}
	// A finding's references are links, the one kind of outside address the
	// report holds, and following one loads nothing into the report.
	link := `<a href="https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP" rel="noopener noreferrer">`
	if !strings.Contains(out, link) {
		t.Errorf("the report has no %s", link)
	}
}

func TestRenderListsEveryScannerAndMarksFailures(t *testing.T) {
	r := sample()
	r.Runs = []report.Run{
		{Scanner: "nuclei", Version: "3.4.10", State: "failed", Error: "nuclei exited with status 2"},
		{Scanner: "testssl", Version: "3.2.1", State: "timed_out"},
		{Scanner: "zap", Version: "2.16.1", State: "completed"},
	}
	head := top(t, render(t, r))
	want := map[string][]string{
		"nuclei":  {"<td>3.4.10</td>", ">Failed<", `<td class="text">nuclei exited with status 2</td>`},
		"testssl": {"<td>3.2.1</td>", ">Timed out<"},
		"zap":     {"<td>2.16.1</td>", ">Completed<"},
	}
	for scanner, parts := range want {
		row := rowOf(t, head, scanner)
		for _, p := range parts {
			if !strings.Contains(row, p) {
				t.Errorf("the row for %s, %s, lacks %s", scanner, row, p)
			}
		}
	}
	const notice = "2 of 3 scanners did not complete, so this report may be missing findings."
	if !strings.Contains(head, notice) {
		t.Errorf("the top of the report does not say %q:\n%s", notice, head)
	}
}

func TestRenderCountsDismissed(t *testing.T) {
	cases := []struct {
		n    int
		want string
	}{
		{0, ""},
		{1, "1 dismissed finding is not listed."},
		{3, "3 dismissed findings are not listed."},
	}
	for _, tc := range cases {
		r := sample()
		r.DismissedCount = tc.n
		out := render(t, r)
		switch {
		case tc.want == "" && strings.Contains(out, "dismissed"):
			t.Errorf("with none dismissed the report mentions dismissals:\n%s", out)
		case tc.want != "" && !strings.Contains(out, tc.want):
			t.Errorf("with %d dismissed the report does not say %q:\n%s", tc.n, tc.want, out)
		}
	}
}

func TestRenderShowsCoverageWarning(t *testing.T) {
	const warning = "Coverage cut short"
	if out := render(t, sample()); strings.Contains(out, warning) {
		t.Errorf("a scan egress refused nothing for warns of coverage:\n%s", out)
	}
	r := sample()
	r.Refusals = []report.Refusal{
		{Host: "cdn.example.net", Port: 443, Reason: "host out of scope"},
		{Host: "shop.example", Port: 80, Reason: "unreachable"},
		{Host: "www.shop.example", Port: 80, Reason: "port not allowed"},
	}
	head := top(t, render(t, r))
	if !strings.Contains(head, "<h2>"+warning+"</h2>") {
		t.Errorf("the top of the report has no %q section:\n%s", warning, head)
	}
	// An unreachable host is no refusal, and the notice does not call it one.
	if !strings.Contains(head, "refused or could not reach the destinations below") {
		t.Errorf("the coverage notice does not say Outrider could not reach some:\n%s", head)
	}
	for _, row := range []string{
		`<td class="url">cdn.example.net</td><td>443</td><td>host out of scope</td>`,
		`<td class="url">shop.example</td><td>80</td><td>unreachable</td>`,
		`<td class="url">www.shop.example</td><td>80</td><td>port not allowed</td>`,
	} {
		if !strings.Contains(head, row) {
			t.Errorf("the coverage warning does not list %s:\n%s", row, head)
		}
	}
}

// A scan that reads as blocked says so ahead of its findings, at the coverage
// warning's weight, with the reason in full. One that does not, says nothing
// of blocks.
func TestRenderShowsTheBlockedWarning(t *testing.T) {
	const heading = "<h2>Blocked</h2>"
	if out := render(t, sample()); strings.Contains(out, heading) || strings.Contains(out, "blocked") {
		t.Errorf("a scan that was not blocked speaks of a block:\n%s", out)
	}
	r := sample()
	r.Route = "tor"
	r.BlockedWarning = true
	r.BlockedReason = "Blocked through Tor at the start: https://shop.example/account. " +
		"zap met a challenge or a wall status in 70% of its 1000 answers."
	r.Refusals = []report.Refusal{{Host: "www.shop.example", Port: 443, Reason: "host out of scope"}}
	head := top(t, render(t, r))
	// The notice names no culprit, as the scan's page does: a Tor scan that
	// no start URL answered, or whose Tor stopped, reads as blocked too.
	for _, want := range []string{
		heading,
		`<p class="notice">This scan was blocked or could not reach the site, so its findings may not be all the site has.</p>`,
		`<p class="text">Blocked through Tor at the start: https://shop.example/account. ` +
			`zap met a challenge or a wall status in 70% of its 1000 answers.</p>`,
	} {
		if !strings.Contains(head, want) {
			t.Errorf("the top of the report lacks %s:\n%s", want, head)
		}
	}
	if blocked, coverage := strings.Index(head, heading), strings.Index(head, "<h2>Coverage cut short</h2>"); coverage < blocked {
		t.Errorf("the report warns of coverage ahead of the block:\n%s", head)
	}
	r.BlockedReason = `<script>alert("x")</script>`
	if out := render(t, r); strings.Contains(out, "<script>") {
		t.Errorf("the blocked reason is not escaped:\n%s", out)
	}
}

// A blocked scan with no findings never reads clean: its empty findings
// carry the caveat, and point at the Blocked section. One that was not
// blocked says plainly it has none.
func TestRenderNeverReadsABlockedScanWithoutFindingsClean(t *testing.T) {
	const (
		plain  = "<p>No findings.</p>"
		caveat = "<p>No findings, but this scan was blocked or could not reach the site (see Blocked).</p>"
	)
	r := sample()
	r.Findings = nil
	if out := render(t, r); !strings.Contains(out, plain) || strings.Contains(out, caveat) {
		t.Errorf("a scan without findings that was not blocked does not say %s alone:\n%s", plain, out)
	}
	r.BlockedWarning, r.BlockedReason = true, "zap met a challenge or a wall status in 70% of its 1000 answers."
	out := render(t, r)
	if !strings.Contains(out, caveat) || strings.Contains(out, plain) {
		t.Errorf("a blocked scan without findings does not say %s in place of %s:\n%s", caveat, plain, out)
	}
	// With findings, the count stands as it is, under the Blocked section.
	r.Findings = sample().Findings
	if out := render(t, r); !strings.Contains(out, "<p>2 findings.</p>") {
		t.Errorf("a blocked scan with findings does not count them:\n%s", out)
	}
}

// R22: a scan whose coverage was cut, as an http:// site that went down
// leaves, may have no findings only because of what it could not reach, so
// its empty findings carry their own caveat and point at Coverage cut short.
// A scan both blocked and cut short keeps the blocked caveat, and a refusal
// of another site's host alone cuts nothing.
func TestRenderNeverReadsACutShortScanWithoutFindingsClean(t *testing.T) {
	const (
		plain   = "<p>No findings.</p>"
		cut     = "<p>No findings, but this scan could not reach all of the site (see Coverage cut short).</p>"
		blocked = "<p>No findings, but this scan was blocked or could not reach the site (see Blocked).</p>"
	)
	r := sample()
	r.Findings = nil
	r.ThirdParty = []report.Refusal{{Host: "fonts.example.net", Port: 443, Reason: "host out of scope"}}
	if out := render(t, r); !strings.Contains(out, plain) || strings.Contains(out, cut) {
		t.Errorf("a scan without findings that only another site's host was refused for does not say %s alone:\n%s", plain, out)
	}
	r.Refusals = []report.Refusal{{Host: "shop.example", Port: 80, Reason: "unreachable"}}
	if out := render(t, r); !strings.Contains(out, cut) || strings.Contains(out, plain) {
		t.Errorf("a cut-short scan without findings does not say %s in place of %s:\n%s", cut, plain, out)
	}
	r.BlockedWarning, r.BlockedReason = true, "zap met a challenge or a wall status in 70% of its 1000 answers."
	if out := render(t, r); !strings.Contains(out, blocked) || strings.Contains(out, cut) {
		t.Errorf("a scan both blocked and cut short without findings does not say %s alone:\n%s", blocked, out)
	}
}

// A scan whose certificate differs from the site's earlier scans' says so
// ahead of its findings, at the coverage warning's weight, with what to check.
// One whose certificate did not change says nothing of certificates.
func TestRenderFlagsAChangedCertificate(t *testing.T) {
	const (
		heading = "<h2>Certificate changed</h2>"
		notice  = `<p class="notice">The certificate this scan saw differs from the one the site's earlier scans saw. ` +
			"A renewal does this, and so can a Tor exit that intercepts the connection, so check when the site's " +
			"certificate was issued.</p>"
	)
	if out := render(t, sample()); strings.Contains(out, heading) || strings.Contains(out, "certificate this scan saw") {
		t.Errorf("a scan whose certificate did not change says it did:\n%s", out)
	}
	r := sample()
	r.CertificateChanged = true
	head := top(t, render(t, r))
	for _, want := range []string{heading, notice} {
		if !strings.Contains(head, want) {
			t.Errorf("the top of the report lacks %s:\n%s", want, head)
		}
	}
}

// Another site's hosts, the fonts, analytics and CDN files a page asks for,
// are listed under their own heading, and refusing them alone sets no
// coverage warning. A start URL that redirects to one of them leaves that
// site unscanned, which the coverage warning lists, as the section says.
func TestRenderListsOtherSitesApart(t *testing.T) {
	const heading = "<h2>Not fetched from other sites</h2>"
	if out := render(t, sample()); strings.Contains(out, heading) {
		t.Errorf("a scan egress refused nothing for lists other sites:\n%s", out)
	}
	r := sample()
	r.ThirdParty = []report.Refusal{
		{Host: "fonts.example.net", Port: 443, Reason: "host out of scope"},
		{Host: "static.third-party.invalid", Port: 80, Reason: "host out of scope"},
	}
	head := top(t, render(t, r))
	if !strings.Contains(head, heading) {
		t.Errorf("the top of the report has no %s section:\n%s", heading, head)
	}
	for _, row := range []string{
		"These alone do not cut the scan's coverage.",
		"A start URL that redirects to another site does. Outrider checks for that as a scan without a session " +
			"starts, and lists what it finds under Coverage cut short.",
		`<td class="url">fonts.example.net</td><td>443</td>`,
		`<td class="url">static.third-party.invalid</td><td>80</td>`,
	} {
		if !strings.Contains(head, row) {
			t.Errorf("the other sites' section does not list %s:\n%s", row, head)
		}
	}
	if strings.Contains(head, "<h2>Coverage cut short</h2>") || strings.Contains(head, `class="notice"`) {
		t.Errorf("a scan that refused other sites' hosts alone warns of coverage:\n%s", head)
	}

	// With refusals that cut coverage too, both sections show, the warning
	// first.
	r.Refusals = []report.Refusal{{Host: "www.shop.example", Port: 443, Reason: "host out of scope"}}
	head = top(t, render(t, r))
	warning, other := strings.Index(head, "<h2>Coverage cut short</h2>"), strings.Index(head, heading)
	if warning < 0 || other < warning {
		t.Errorf("the report does not warn of coverage ahead of the other sites:\n%s", head)
	}
}

// The site's other hosts, those its pages load from that no start URL names,
// are a hint under their own heading: what to add to scan them, and no
// warning. A scan that refused only those and found nothing says plainly it
// has no findings. The section sits after the coverage warning and before the
// other sites.
func TestRenderHintsAtOtherHostsOfTheSite(t *testing.T) {
	const (
		heading = "<h2>Other hosts of the site</h2>"
		hint    = "<p>Pages also load from these hosts. Add one as a start URL to scan it.</p>"
	)
	if out := render(t, sample()); strings.Contains(out, heading) {
		t.Errorf("a scan egress refused nothing for lists other hosts of the site:\n%s", out)
	}
	r := sample()
	r.Findings = nil
	r.OtherHosts = []report.Refusal{
		{Host: "api.shop.example", Port: 443, Reason: "host out of scope"},
		{Host: "shop.example", Port: 8443, Reason: "port not allowed"},
	}
	out := render(t, r)
	head := top(t, out)
	for _, want := range []string{
		heading, hint,
		`<td class="url">api.shop.example</td><td>443</td>`,
		`<td class="url">shop.example</td><td>8443</td>`,
	} {
		if !strings.Contains(head, want) {
			t.Errorf("the top of the report lacks %s:\n%s", want, head)
		}
	}
	if strings.Contains(head, "<h2>Coverage cut short</h2>") || strings.Contains(head, `class="notice"`) {
		t.Errorf("a scan that refused other hosts of the site alone warns:\n%s", head)
	}
	if !strings.Contains(out, "<p>No findings.</p>") {
		t.Errorf("a scan without findings that refused other hosts of the site alone does not say No findings:\n%s", out)
	}

	r.Refusals = []report.Refusal{{Host: "shop.example", Port: 443, Reason: "unreachable"}}
	r.ThirdParty = []report.Refusal{{Host: "fonts.example.net", Port: 443, Reason: "host out of scope"}}
	head = top(t, render(t, r))
	cut, hosts, other := strings.Index(head, "<h2>Coverage cut short</h2>"), strings.Index(head, heading),
		strings.Index(head, "<h2>Not fetched from other sites</h2>")
	if cut < 0 || hosts < cut || other < hosts {
		t.Errorf("the report does not list the cut, the other hosts and the other sites in that order:\n%s", head)
	}
}

func TestRenderPrintsLevelAndSession(t *testing.T) {
	cases := []struct {
		level, levelText string
		hasSession       bool
		sessionText      string
	}{
		{
			"safe", "Safe: crawling, passive checks, the nuclei templates not tagged intrusive, the TLS setup, " +
				"and common paths guessed from a wordlist.",
			false, "No, the scan ran logged out.",
		},
		{
			"attack", "Attack: everything in Safe, plus active attack payloads such as injection and XSS, " +
				"and a larger wordlist that also searches each directory it finds.",
			true, "Yes, the scan ran logged in. The session itself is not in this report.",
		},
	}
	for _, tc := range cases {
		r := sample()
		r.Level, r.HasSession = tc.level, tc.hasSession
		head := top(t, render(t, r))
		for _, want := range []string{
			"<dt>Level</dt><dd>" + tc.levelText + "</dd>",
			"<dt>Session</dt><dd>" + tc.sessionText + "</dd>",
		} {
			if !strings.Contains(head, want) {
				t.Errorf("a %s scan with session %v does not say %s:\n%s", tc.level, tc.hasSession, want, head)
			}
		}
	}
}

// Through Tor feroxbuster takes Safe's wordlist at both levels (R21), so a
// Tor Attack scan's level line does not promise the larger one. Safe's line
// is the same on both routes.
func TestRenderPrintsTheAttackLevelOfATorScan(t *testing.T) {
	r := sample()
	r.Level, r.Route = "attack", "tor"
	head := top(t, render(t, r))
	const want = "<dt>Level</dt><dd>Attack: everything in Safe, plus active attack payloads such as injection and " +
		"XSS. Through Tor, feroxbuster uses Safe's wordlist and searches each directory it finds.</dd>"
	if !strings.Contains(head, want) || strings.Contains(head, "larger wordlist") {
		t.Errorf("a Tor Attack scan's report does not say %s:\n%s", want, head)
	}
	r.Level = "safe"
	const safe = "<dt>Level</dt><dd>Safe: crawling, passive checks, the nuclei templates not tagged intrusive, " +
		"the TLS setup, and common paths guessed from a wordlist.</dd>"
	if head := top(t, render(t, r)); !strings.Contains(head, safe) {
		t.Errorf("a Tor Safe scan's report does not say %s:\n%s", safe, head)
	}
}

func TestRenderPrintsTheRoute(t *testing.T) {
	for route, text := range map[string]string{"direct": "Direct", "tor": "Through Tor"} {
		r := sample()
		r.Route = route
		if head := top(t, render(t, r)); !strings.Contains(head, "<dt>Route</dt><dd>"+text+"</dd>") {
			t.Errorf("a %s scan's report does not say %s:\n%s", route, text, head)
		}
	}
}

func TestRenderSaysWhenTheScanIsUnfinished(t *testing.T) {
	runs := func(state string) []report.Run {
		return []report.Run{
			{Scanner: "nuclei", State: state}, {Scanner: "testssl", State: state}, {Scanner: "zap", State: state},
		}
	}
	cases := []struct {
		status string
		runs   []report.Run
		notice string
	}{
		{"queued", runs("pending"), "This scan had not started when this report was made, so it has no findings yet."},
		{"running", runs("running"), "This scan was still running when this report was made, so its findings are incomplete."},
		{"completed", runs("completed"), ""},
	}
	for _, tc := range cases {
		r := sample()
		r.Status, r.Runs = tc.status, tc.runs
		if tc.status == "queued" {
			r.StartedAt, r.FinishedAt, r.Findings = time.Time{}, time.Time{}, nil
		}
		out := render(t, r)
		if tc.notice == "" {
			if strings.Contains(out, `class="notice"`) {
				t.Errorf("a %s scan whose scanners all completed carries a notice:\n%s", tc.status, out)
			}
			continue
		}
		at, scanners := strings.Index(out, tc.notice), strings.Index(out, "<h2>Scanners</h2>")
		if at < 0 || scanners < 0 || at > scanners {
			t.Errorf("a %s scan's report does not open with %q:\n%s", tc.status, tc.notice, out)
		}
	}

	r := sample()
	r.Status, r.Runs = "queued", runs("pending")
	r.StartedAt, r.FinishedAt, r.Findings = time.Time{}, time.Time{}, nil
	out := render(t, r)
	for _, want := range []string{
		"<dt>Status</dt><dd>Queued</dd>", "<dt>Started</dt><dd>Not yet</dd>", "<dt>Finished</dt><dd>Not yet</dd>",
		"<p>No findings.</p>",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("a queued scan's report lacks %s:\n%s", want, out)
		}
	}
}

func TestRenderPrintsTheScanAndItsFindings(t *testing.T) {
	out := render(t, sample())
	for _, want := range []string{
		"<title>Scan report for Shop</title>",
		"<h1>Shop</h1>",
		`<li class="url">https://shop.example/account</li>`,
		"<dt>Status</dt><dd>Completed</dd>",
		"<dt>Started</dt><dd>2026-12-03 09:30 UTC</dd>",
		"<dt>Finished</dt><dd>2026-12-03 10:12 UTC</dd>",
		"<dt>Report made</dt><dd>2026-12-03 10:17 UTC by Outrider 0.2.0</dd>",
		"<p>2 findings.</p>",
		// The severity is a word, so it reads in black and white.
		`<span class="sev">High</span> Git config exposed`,
		`<span class="sev">Medium</span> Content Security Policy header not set`,
		"zap rule 10038 on shop.example, CWE-693, confidence high",
		"Partial: the scanner was stopped before it finished, so this finding may be incomplete.",
		"<pre>[core]\n\trepositoryformatversion = 0</pre>",
		`GET <span class="url">https://shop.example/account</span>, parameter <code>next</code>`,
		"138 more locations not listed.",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the report lacks %s", want)
		}
	}
	if high, medium := strings.Index(out, "Git config exposed</h3>"), strings.Index(out, "header not set</h3>"); high > medium {
		t.Error("the findings are not in the order given")
	}
	if strings.Count(out, "Partial:") != 1 {
		t.Error("a finding that is not partial is marked partial")
	}
}

func TestRenderEscapesFindingText(t *testing.T) {
	const payload = "<script>alert(1)</script>"
	r := sample()
	r.SiteName = payload
	r.Findings[0].Title = payload
	r.Findings[0].Locations[0].Evidence = payload
	r.Findings[1].Description = payload
	r.Runs[0].Error = payload
	out := render(t, r)
	if strings.Contains(strings.ToLower(out), "<script") {
		t.Fatalf("finding text reached the report as markup:\n%s", out)
	}
	// The title element, the heading, the finding's title, its evidence, the
	// other finding's description and the run's error.
	if got := strings.Count(out, "&lt;script&gt;alert(1)&lt;/script&gt;"); got != 6 {
		t.Errorf("the escaped payload appears %d times, want 6:\n%s", got, out)
	}
}

// Only an http or https reference with a host is a link, as in the UI. A
// protocol-relative one would open file://host/share, a network share, from
// the report on disk, and a script one would be a dead link that reads live.
// Each of those keeps its text.
func TestRenderLinksOnlyWebReferences(t *testing.T) {
	r := sample()
	r.Findings[1].References = []string{
		"javascript:alert(1)", "JavaScript:alert(document.domain)", " javascript:alert(1)",
		"data:text/html,hi", "vbscript:msgbox(1)", "//host/share", "mailto:security@shop.example",
		"https:///no-host", "https://ok.example/advice", "HTTP://ok.example/old",
	}
	out := render(t, r)
	for _, text := range []string{
		"javascript:alert(1)", "JavaScript:alert(document.domain)", "data:text/html,hi",
		"vbscript:msgbox(1)", "//host/share", "mailto:security@shop.example", "https:///no-host",
	} {
		if !strings.Contains(out, `<li class="url">`+text+`</li>`) {
			t.Errorf("the reference %s is not plain text:\n%s", text, out)
		}
	}
	for _, link := range []string{
		`<a href="https://ok.example/advice" rel="noopener noreferrer">https://ok.example/advice</a>`,
		`<a href="HTTP://ok.example/old" rel="noopener noreferrer">HTTP://ok.example/old</a>`,
	} {
		if !strings.Contains(out, link) {
			t.Errorf("the report has no %s:\n%s", link, out)
		}
	}
	if links := strings.Count(out, "<a "); links != 2 {
		t.Errorf("%d links, want the 2 web addresses alone:\n%s", links, out)
	}
}

func TestFilenameSlugsTheSiteName(t *testing.T) {
	cases := []struct{ name, want string }{
		{"Shop", "outrider-shop-scan-7.html"},
		{`My "Shop"; v2`, "outrider-my-shop-v2-scan-7.html"},
		{"Shop\r\nContent-Type: text/html", "outrider-shop-content-type-text-html-scan-7.html"},
		{"Магазин", "outrider-site-scan-7.html"},
		{"Café 24", "outrider-caf-24-scan-7.html"},
		{"--Shop--", "outrider-shop-scan-7.html"},
		{strings.Repeat("a", 60), "outrider-" + strings.Repeat("a", 50) + "-scan-7.html"},
		// The cut lands on a hyphen, which goes too.
		{strings.Repeat("a", 49) + " b", "outrider-" + strings.Repeat("a", 49) + "-scan-7.html"},
	}
	for _, tc := range cases {
		if got := report.Filename(tc.name, 7); got != tc.want {
			t.Errorf("Filename(%q, 7) = %q, want %q", tc.name, got, tc.want)
		}
	}
}
