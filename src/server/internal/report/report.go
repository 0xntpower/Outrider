// Package report renders a scan as one self-contained HTML file, which the
// owner downloads from the scan's page, may hand to the site's owner, and
// prints to PDF from the browser. The file loads nothing: its stylesheet is
// inline, it holds no script, and its Content-Security-Policy refuses
// anything else, so it reads the same opened from disk as served.
//
// A report says which scanners ran, at which level, and which did not
// complete, and whether the scan was blocked or could not reach the site,
// ahead of its findings and again in place of them when it has none, so a
// scanner that failed or a site that blocked never makes a site look clean.
// It says whether the scan had a session and never holds the session itself:
// Report has no field that could carry one.
//
// Report, Run and Refusal are plain values. Render and Filename are safe for
// concurrent use.
package report

import (
	_ "embed" // the template, report.html.tmpl
	"fmt"
	"html/template"
	"io"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"outrider/internal/finding"
)

// ContentSecurityPolicy is the policy the report declares in a meta element:
// no script, nothing fetched from anywhere, and inline styles alone. The
// export route sends it as a header too.
const ContentSecurityPolicy = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"

// Report is what one scan's report says. Level, Route, Status and each Run's
// State are in the text form job and scan give them: safe or attack, direct
// or tor, queued, running, completed, failed or cancelled, and pending,
// running, completed, failed, cancelled or timed_out. HasSession records only
// that the scan had a session. The times are UTC, and StartedAt and
// FinishedAt are zero until the scan starts and ends.
type Report struct {
	SiteName   string
	URLs       []string
	Level      string
	Route      string
	HasSession bool
	Status     string
	// BlockedWarning is set when something says the scan was blocked or
	// could not reach the site, and the report warns of it at the coverage
	// warning's weight, with BlockedReason, the owner's account of why, and
	// says so in place of an empty list of findings.
	BlockedWarning bool
	BlockedReason  string
	// CertificateChanged is set when a certificate the scan saw differs from
	// the one the site's earlier scans saw on the same host and port, and the
	// report warns of it at the coverage warning's weight, with what to check.
	CertificateChanged bool
	StartedAt          time.Time
	FinishedAt         time.Time
	// Runs are the scanners' runs, in the order the report lists them.
	Runs []Run
	// Findings are listed in the order given. The caller leaves out the
	// dismissed ones and counts them in DismissedCount.
	Findings       []finding.Stored
	DismissedCount int
	// Refusals are the destinations egress refused or could not reach
	// during the scan that cut its coverage. When there is any, the report
	// warns that the scan missed what they serve, and says so in place of an
	// empty list of findings unless BlockedWarning already does. OtherHosts
	// are the site's other hosts and ports that its pages load from and no
	// start URL names, which the report lists as a hint, with what to add to
	// scan them. ThirdParty are the hosts of other sites egress refused,
	// which the report lists apart. Neither is warned of.
	Refusals   []Refusal
	OtherHosts []Refusal
	ThirdParty []Refusal
	// OutriderVersion is the version of Outrider that made the report, at
	// GeneratedAt.
	OutriderVersion string
	GeneratedAt     time.Time
}

// Run is one scanner's run in the scan. Error says why it failed.
type Run struct {
	Scanner string
	Version string
	State   string
	Error   string
}

// Refusal is one destination egress refused or could not reach during the
// scan. Reason says which, in egress's words. The report prints it only for
// a destination that cut the scan's coverage.
type Refusal struct {
	Host   string
	Port   int
	Reason string
}

// completed is the State of a run that ran to its end.
const completed = "completed"

// maxSlug caps the site name's share of Filename, in bytes.
const maxSlug = 50

// notSlug matches a run of the characters Filename's slug leaves out.
var notSlug = regexp.MustCompile(`[^a-z0-9]+`)

//go:embed report.html.tmpl
var source string

var page = template.Must(template.New("report").Funcs(template.FuncMap{
	"done":       done,
	"incomplete": incomplete,
	"sentence":   sentence,
	"unlisted":   unlisted,
	"webAddress": webAddress,
	"when":       when,
}).Parse(source))

// Render writes r to w as one HTML document. All of r's text is escaped, and
// a reference is a link only when it is an http or https URL with a host:
// any other keeps its text and has no link. On an error w may hold part of a
// document, so a caller that answers a request renders into a buffer first.
func Render(w io.Writer, r Report) error {
	if err := page.Execute(w, r); err != nil {
		return fmt.Errorf("render the report: %w", err)
	}
	return nil
}

// Filename is the report's file name for scan id of the site named siteName:
// outrider-<slug>-scan-<id>.html. The slug is the name in lowercase, with each
// run of characters outside a-z and 0-9 made one hyphen, trimmed of hyphens
// and cut to 50 bytes, or site when nothing is left, as of a name in another
// script. So the name needs no quoting in a header or on any file system.
func Filename(siteName string, id int64) string {
	slug := strings.Trim(notSlug.ReplaceAllString(strings.ToLower(siteName), "-"), "-")
	if len(slug) > maxSlug {
		slug = strings.TrimRight(slug[:maxSlug], "-")
	}
	if slug == "" {
		slug = "site"
	}
	return "outrider-" + slug + "-scan-" + strconv.FormatInt(id, 10) + ".html"
}

// done reports whether the run ran to its end.
func done(r Run) bool {
	return r.State == completed
}

// incomplete counts the runs that did not run to their end.
func incomplete(runs []Run) int {
	n := 0
	for _, r := range runs {
		if !done(r) {
			n++
		}
	}
	return n
}

// sentence is a text form as the report prints it, timed_out as Timed out.
// Text forms are lowercase ASCII.
func sentence(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + strings.ReplaceAll(s[1:], "_", " ")
}

// unlisted counts the places a finding was seen that it does not list. A
// stored finding went through finding.Collapse, whose LocationCount counts
// every location it lists.
func unlisted(f finding.Stored) int {
	return f.LocationCount - len(f.Locations)
}

// webAddress reports whether ref, a finding's reference, is an http or https
// URL with a host, the one kind the report links, as the UI does. A scanner
// copies references from what it scanned, and the owner may open the report
// from disk, where a protocol-relative //host/share opens a network share.
func webAddress(ref string) bool {
	u, err := url.Parse(ref)
	if err != nil {
		// A reference that does not parse, such as one with a control
		// character, stays text.
		return false
	}
	return (u.Scheme == "http" || u.Scheme == "https") && u.Host != ""
}

// when is t as the report prints it, to the minute in UTC, or Not yet for
// the zero time.
func when(t time.Time) string {
	if t.IsZero() {
		return "Not yet"
	}
	return t.UTC().Format("2006-01-02 15:04 UTC")
}
