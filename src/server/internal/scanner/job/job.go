// Package job is the contract between the server and the runner inside each
// scanner container. The two share no network. Each scanner has a volume that
// only it and the server mount, and one job at a time passes through a
// directory on it (see Dir). Both sides import this package, so the file names
// and formats cannot drift apart.
//
// A Job carries the owner's session headers. They reach the runner through
// job.json and nowhere else: Header, Headers and Job redact the values in every
// fmt verb and in slog output, and only their JSON form keeps them.
//
// The types are plain values with no synchronization.
package job

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"outrider/internal/finding"
)

// Level is how hard a scan may hit a site. The zero value means unset and is
// not a level, so it neither marshals nor parses.
type Level int

// The levels.
const (
	// Safe crawls and runs passive and non-intrusive checks only.
	Safe Level = iota + 1
	// Attack adds active attack payloads, such as injection and XSS.
	Attack
)

var levelNames = [...]string{
	Safe:   "safe",
	Attack: "attack",
}

// ParseLevel reads the text form, "safe" or "attack", in lowercase only.
// Anything else is an error.
func ParseLevel(s string) (Level, error) {
	for l := Safe; l <= Attack; l++ {
		if levelNames[l] == s {
			return l, nil
		}
	}
	return 0, fmt.Errorf("unknown level %q", s)
}

func (l Level) valid() bool {
	return l >= Safe && l <= Attack
}

// String returns the text form, or Level(n) for a value that is not a level.
func (l Level) String() string {
	if !l.valid() {
		return "Level(" + strconv.Itoa(int(l)) + ")"
	}
	return levelNames[l]
}

// MarshalText returns the text form. It fails on a value that is not a level,
// the unset zero included, so no job is written without one.
func (l Level) MarshalText() ([]byte, error) {
	if !l.valid() {
		return nil, fmt.Errorf("marshal %v: not a level", l)
	}
	return []byte(levelNames[l]), nil
}

// UnmarshalText parses the text form as ParseLevel does, and leaves l
// unchanged on an error.
func (l *Level) UnmarshalText(b []byte) error {
	v, err := ParseLevel(string(b))
	if err != nil {
		return err
	}
	*l = v
	return nil
}

// State is where a job stands, as the runner reports it in status.json. The
// zero value means unset and is not a state, so it neither marshals nor
// parses.
type State int

// The states. A job starts Running and ends in one of the others.
const (
	Running State = iota + 1
	Completed
	Failed
	Cancelled
	TimedOut
)

var stateNames = [...]string{
	Running:   "running",
	Completed: "completed",
	Failed:    "failed",
	Cancelled: "cancelled",
	TimedOut:  "timed_out",
}

func (s State) valid() bool {
	return s >= Running && s <= TimedOut
}

// Terminal reports whether the job has ended: every state but Running. The
// unset zero has not ended.
func (s State) Terminal() bool {
	return s.valid() && s != Running
}

// String returns the text form, or State(n) for a value that is not a state.
func (s State) String() string {
	if !s.valid() {
		return "State(" + strconv.Itoa(int(s)) + ")"
	}
	return stateNames[s]
}

// MarshalText returns the text form. It fails on a value that is not a state,
// the unset zero included.
func (s State) MarshalText() ([]byte, error) {
	if !s.valid() {
		return nil, fmt.Errorf("marshal %v: not a state", s)
	}
	return []byte(stateNames[s]), nil
}

// UnmarshalText parses one of "running", "completed", "failed", "cancelled"
// or "timed_out", and leaves s unchanged on an error.
func (s *State) UnmarshalText(b []byte) error {
	for v := Running; v <= TimedOut; v++ {
		if stateNames[v] == string(b) {
			*s = v
			return nil
		}
	}
	return fmt.Errorf("unknown state %q", b)
}

// Header is one session header the owner pasted, such as a Cookie or an
// Authorization header. Its value is a credential. String, Format and
// LogValue show the name only, and the JSON form, which job.json uses, is the
// one place the value appears.
type Header struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// String returns "Name: [redacted]".
func (h Header) String() string {
	return h.Name + ": [redacted]"
}

// Format prints String under every verb, %#v and %x included, so no fmt
// verb reaches the value.
func (h Header) Format(f fmt.State, verb rune) {
	fmt.Fprintf(f, fmt.FormatString(f, verb), h.String())
}

// LogValue logs String. slog's JSON handler would otherwise encode the header
// as JSON, value included.
func (h Header) LogValue() slog.Value {
	return slog.StringValue(h.String())
}

// Headers is a session: the headers every request of a scan carries. Each
// element formats through Header, and the slice logs its names only.
type Headers []Header

// LogValue logs the header names only.
func (h Headers) LogValue() slog.Value {
	names := make([]string, 0, len(h))
	for _, hd := range h {
		names = append(names, hd.Name)
	}
	return slog.AnyValue(names)
}

const (
	maxHeaders     = 10
	maxHeaderValue = 8 << 10
)

// ValidateHeaders checks a session where the owner enters it. It allows at
// most 10 headers. Each name must be an RFC 9110 token, and each value at most
// 8 KiB of RFC 9110 field-value characters, which rules out CR, LF, NUL and
// every other control character but tab, so no header can smuggle in another.
//
// It also refuses what a bundled scanner would send changed: nuclei cuts a
// header at its first #, reads #, ' and ` in a name as a comment or a quote,
// and sends one header of each name. So no value may hold #, no name #, ' or `,
// and no name may repeat an earlier one in any case.
//
// The error names the 1-based position of the first bad header and what to
// change in it, and never holds a value, or a name that failed the check, since either may hold the
// session.
func ValidateHeaders(h Headers) error {
	if len(h) > maxHeaders {
		return fmt.Errorf("header %d: remove it and those after it, since a session holds at most %d", maxHeaders+1, maxHeaders)
	}
	seen := make(map[string]int, len(h))
	for i, hd := range h {
		if err := hd.validate(); err != nil {
			return fmt.Errorf("header %d: %w", i+1, err)
		}
		name := strings.ToLower(hd.Name)
		if first, ok := seen[name]; ok {
			// A scanner sends one header of each name.
			return fmt.Errorf("header %d: remove it or rename it, since header %d has the same name", i+1, first)
		}
		seen[name] = i + 1
	}
	return nil
}

func (h Header) validate() error {
	switch {
	case h.Name == "":
		return errors.New("enter its name")
	case !isToken(h.Name) || strings.ContainsAny(h.Name, "#'`"):
		return errors.New("use only letters, digits and !$%&*+-.^_|~ in its name")
	case len(h.Value) > maxHeaderValue:
		return fmt.Errorf("shorten its value to %d KiB or less", maxHeaderValue>>10)
	case !isFieldValue(h.Value):
		return errors.New("remove CR, LF, NUL and any other control character from its value")
	case strings.Contains(h.Value, "#"):
		return errors.New("remove the # from its value, since nuclei cuts a header there")
	}
	return nil
}

// isToken reports whether s is an RFC 9110 token.
func isToken(s string) bool {
	for _, r := range s {
		switch {
		case 'a' <= r && r <= 'z', 'A' <= r && r <= 'Z', '0' <= r && r <= '9':
		case strings.ContainsRune("!#$%&'*+-.^_`|~", r):
		default:
			return false
		}
	}
	return s != ""
}

// isFieldValue reports whether s holds only RFC 9110 field-value characters:
// visible ASCII, bytes from 0x80 up, space and tab.
func isFieldValue(s string) bool {
	for i := range len(s) {
		if b := s[i]; (b < ' ' && b != '\t') || b == 0x7f {
			return false
		}
	}
	return true
}

// LogoutPath matches a path with its query, or a whole URL, that ends a
// session: a path segment that holds logout, log-out, log_out, logoff,
// signout, sign-out, sign_out or signoff, in any case, as /Account/LogOut,
// /admin_logout and /logout.php do, or a query parameter whose value is one
// of them, as in ?action=logout. Many sites end the session on any request
// to one, so a job with a session never requests one, or the rest of its
// scan would run logged out. The host is never a match, and nor is a query
// value that only holds such a word, as ?next=/logout does.
//
// Its text reads the same in Java's syntax, which ZAP's context takes, and
// holds no comma, at which katana splits a -cos value. Safe for concurrent
// use.
var LogoutPath = regexp.MustCompile(`(?i)^(?:[a-z][a-z0-9+.-]*://[^/?#]*)?(?:/[^/?#]*)*(?:/[^/?#]*(?:log[-_]?out|logoff|sign[-_]?out|signoff)[^/?#]*(?:[/?#].*)?|\?(?:[^#]*&)?[^=&#]*=(?:log[-_]?out|logoff|sign[-_]?out|signoff)(?:[&#].*)?)$`)

// LogsOut reports whether LogoutPath matches u's path and query, each
// percent-decoded as the site reads it. url.Parse has decoded the path. The
// query is decoded one &-separated piece at a time, and a piece stays as it
// stands only when its own decode fails, so a bad escape in one parameter
// never hides a logout value in another. A URL whose text LogoutPath matches
// may still escape what it matches, so a caller that has the text checks
// both.
func LogsOut(u *url.URL) bool {
	target := u.Path
	if u.RawQuery != "" {
		pieces := strings.Split(u.RawQuery, "&")
		for i, piece := range pieces {
			if decoded, err := url.PathUnescape(piece); err == nil {
				pieces[i] = decoded
			}
		}
		target += "?" + strings.Join(pieces, "&")
	}
	return LogoutPath.MatchString(target)
}

// Rate bounds how hard a scanner drives the site during one job.
type Rate struct {
	RequestsPerSecond int `json:"requests_per_second"`
	Concurrency       int `json:"concurrency"`
}

// Job is one scanner's share of a scan, as the server writes it to job.json.
// ID is "<scan id>-<scanner>". Proxy is the egress address the scanner must
// send every request through, and Deadline the time by which the job must
// have ended. Headers is the session, if the scan has one. Tor is set when
// Proxy is the Tor egress, whose exits are slow, so an adapter may do less
// within the deadline: feroxbuster takes Safe's wordlist at both levels.
type Job struct {
	ID       string    `json:"id"`
	ScanID   int64     `json:"scan_id"`
	Scanner  string    `json:"scanner"`
	Level    Level     `json:"level"`
	URLs     []string  `json:"urls"`
	Headers  Headers   `json:"headers,omitempty"`
	Proxy    string    `json:"proxy"`
	Tor      bool      `json:"tor,omitempty"`
	Deadline time.Time `json:"deadline"`
	Rate     Rate      `json:"rate"`
}

// ProxyAddress returns the host and port of Proxy, which must be
// http://host:port and nothing more, with a host that is a DNS name or an IP
// address. Each scanner hands them to its tool in a shape of its own, and a
// host of any other characters could change that shape: nuclei, for one,
// reads a comma as a list.
func (j Job) ProxyAddress() (host, port string, err error) {
	u, err := url.Parse(j.Proxy)
	if err != nil {
		return "", "", fmt.Errorf("the proxy: %w", err)
	}
	host, port = u.Hostname(), u.Port()
	if u.Scheme != "http" || !proxyHost(host) || port == "" || u.User != nil ||
		(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return "", "", fmt.Errorf("the proxy %q is not http://host:port", j.Proxy)
	}
	return host, port, nil
}

// proxyHost reports whether host is a DNS name or an IP address without a
// zone.
func proxyHost(host string) bool {
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Zone() == ""
	}
	for _, r := range host {
		if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '-' && r != '.' {
			return false
		}
	}
	return host != ""
}

// maxDNSName is the longest DNS name, in its dotted text form.
const maxDNSName = 253

// dnsName is a host name of letters, digits and inner hyphens, in lowercase
// as finding.NormalizeHost leaves it, with labels of 1 to 63 characters.
var dnsName = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// ParseStartURL parses raw, one of a job's URLs, and checks it is one every
// scanner can be handed: an http or https URL whose host, after
// finding.NormalizeHost, is a DNS name or an IP address without a zone, and
// whose port, when it names one, is from 1 to 65535. Each adapter passes the
// host to its tool in a shape of its own, testssl.sh as a word of its command
// line, where a host of other characters could read as an option.
//
// It returns the URL as url.Parse reads it, untouched, for the adapter to
// build its tool's input from.
func ParseStartURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("start URL: %w", err)
	}
	switch {
	case u.Scheme != "http" && u.Scheme != "https":
		return nil, fmt.Errorf("start URL %q is not an http or https URL", raw)
	case u.Hostname() == "":
		return nil, fmt.Errorf("start URL %q has no host", raw)
	case !validHost(finding.NormalizeHost(u.Hostname())):
		return nil, fmt.Errorf("start URL %q: the host is neither a DNS name nor an IP address", raw)
	}
	if port := u.Port(); port != "" {
		if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
			return nil, fmt.Errorf("start URL %q: the port is not a number from 1 to 65535", raw)
		}
	}
	return u, nil
}

// validHost reports whether host, normalized, is a DNS name or an IP address
// without a zone.
func validHost(host string) bool {
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Zone() == ""
	}
	return len(host) <= maxDNSName && dnsName.MatchString(host)
}

// LogValue logs every field with the headers reduced to their names. slog's
// JSON handler would otherwise encode the job as job.json holds it, session
// included.
func (j Job) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("id", j.ID),
		slog.Int64("scan_id", j.ScanID),
		slog.String("scanner", j.Scanner),
		slog.String("level", j.Level.String()),
		slog.Any("urls", j.URLs),
		slog.Any("headers", j.Headers),
		slog.String("proxy", j.Proxy),
		slog.Bool("tor", j.Tor),
		slog.Time("deadline", j.Deadline),
		slog.Int("requests_per_second", j.Rate.RequestsPerSecond),
		slog.Int("concurrency", j.Rate.Concurrency),
	)
}

// Status is what the runner reports in status.json, rewritten while the job
// runs. Phase is a short progress text such as "spidering", Version the
// scanner's own version, and Error the reason a job Failed. Observed is set
// on a final status alone, and only by a scanner whose adapter reports what
// it saw: nil means unreported, never that nothing was seen.
type Status struct {
	JobID     string        `json:"job_id"`
	State     State         `json:"state"`
	Phase     string        `json:"phase,omitempty"`
	Version   string        `json:"version,omitempty"`
	Error     string        `json:"error,omitempty"`
	Observed  *Observations `json:"observed,omitempty"`
	UpdatedAt time.Time     `json:"updated_at"`
}

// Observations is what a scanner saw of the site besides its findings,
// reported once, on a job's final status. A job that did not complete saw
// less than a whole run would have, and its status's State says so.
type Observations struct {
	// Answers counts the tool's answers, for a tool that can count them.
	Answers *Answers `json:"answers,omitempty"`
	// Certificates are the certificates the site served.
	Certificates []Certificate `json:"certificates,omitempty"`
}

// Answers counts the answers a tool got and how many of them were a
// challenge, a 403 or a 429. Requests counts every request the tool made,
// answered or not, and Unanswered those that got no answer at all, a timeout
// or a refused connection, for a tool that counts them, as feroxbuster's
// statistics do. Both are zero, and out of the JSON, when it does not.
type Answers struct {
	Total      int `json:"total"`
	Blocked    int `json:"blocked"`
	Requests   int `json:"requests,omitempty"`
	Unanswered int `json:"unanswered,omitempty"`
}

// Certificate is one certificate a site served on a host and port of a job,
// by its SHA-256 fingerprint.
type Certificate struct {
	Host   string `json:"host"`
	Port   int    `json:"port"`
	SHA256 string `json:"sha256"` // lowercase hex, no separators
}
