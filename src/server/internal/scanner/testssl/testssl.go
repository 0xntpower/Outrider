// Package testssl is the runner's adapter for testssl.sh, which tests the TLS
// setup of each HTTPS host a scan names.
//
// A job runs testssl.sh once, in its mass testing mode, over every distinct
// host and port among the job's https URLs, one after the other. Every
// connection goes through egress, which also resolves the hosts' names, since
// the scan network resolves none. Each host's results land in a flat JSON
// file of their own in the work directory, which Findings reads, and Observe
// for the certificates each host served.
//
// testssl.sh sends no session and takes no rate, so a job's Headers and Rate
// are unused, and a Safe job runs as an Attack job does.
package testssl

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"outrider/internal/finding"
	"outrider/internal/scanner/job"
	"outrider/internal/scanner/runner"
)

// Name is the scanner's name: OUTRIDER_SCANNER's value in its image, and the
// Scanner of its findings.
const Name = "testssl"

const (
	// tool is testssl.sh's command, on the image's PATH.
	tool = "testssl.sh"
	// targetsFile, in the work directory, lists the hosts to test, one
	// host:port per line, as testssl.sh's --file reads them.
	targetsFile = "targets.txt"
	// noHTTPS is the phase of a job with no https URL, which leaves
	// testssl.sh nothing to test.
	noHTTPS = "no HTTPS start URL"
	// firstErrorCode is the lowest exit code testssl.sh stops on an error
	// with. 242 to 255 each name an error, and below them a run finished.
	firstErrorCode = 242
	// versionWait bounds the wait for testssl.sh's output once its context
	// has killed it, since a child of it may hold the output open.
	versionWait = time.Second
	// maxResultsSize bounds one host's results file. Its findings quote what
	// the site sent, and a larger file is an error, never a truncated read.
	maxResultsSize = 64 << 20
	// scanTime is the id of the entry that ends a host's results. testssl.sh
	// rates it WARN when the host's run stopped early.
	scanTime = "scanTime"
	// cveRecord is the address of a CVE's record, before its id.
	cveRecord = "https://www.cve.org/CVERecord?id="
)

// severities maps the ratings testssl.sh gives a finding onto finding's.
// It rates the rest of its entries OK, INFO or DEBUG, which are no finding,
// WARN, a problem of its own, and FATAL, a host it could not test.
var severities = map[string]finding.Severity{
	"CRITICAL": finding.Critical,
	"HIGH":     finding.High,
	"MEDIUM":   finding.Medium,
	"LOW":      finding.Low,
}

var (
	// startLine is the line testssl.sh starts each host with.
	startLine = regexp.MustCompile(`^ Start \S+ \S+ +-->> (\S+) <<--`)
	// sectionLine is the headline of one of testssl.sh's checks.
	sectionLine = regexp.MustCompile(`^ (Testing|Running|Checking|Rating)( .*?) *$`)
	// versionLine is the line of testssl.sh's banner that names its version.
	versionLine = regexp.MustCompile(`testssl\.sh version (\S+)`)
	// servedFingerprint matches the id of the SHA-256 fingerprint of a
	// certificate a host served: cert_fingerprintSHA256 when it served one,
	// with " <hostCert#n>" after it for each of several. The ids of its
	// intermediates' fingerprints start with intermediate_.
	servedFingerprint = regexp.MustCompile(`^cert_fingerprintSHA256(?: <hostCert#[1-9][0-9]*>)?$`)
)

// Adapter runs testssl.sh for the runner. It holds no state, so it is safe
// for concurrent use.
type Adapter struct{}

// New returns the testssl.sh adapter.
func New() Adapter {
	return Adapter{}
}

// Steps returns j's one step: the testssl.sh run Command prepares, to the
// job's deadline.
func (a Adapter) Steps(j job.Job) ([]runner.Step, error) {
	return []runner.Step{{
		Name:  tool,
		Share: 1,
		Command: func(ctx context.Context, work string, _ time.Time) (*exec.Cmd, error) {
			return a.Command(ctx, j, work)
		},
		Progress: a.Progress,
		ExitOK:   a.ExitOK,
	}}, nil
}

// Command writes the job's targets to the work directory and returns the
// testssl.sh run that tests them through the job's proxy. A job with no https
// URL gets a command that only prints why there is nothing to test, so it
// completes with no findings.
func (Adapter) Command(_ context.Context, j job.Job, work string) (*exec.Cmd, error) {
	proxyHost, proxyPort, err := j.ProxyAddress()
	if err != nil {
		return nil, err
	}
	targets, err := tlsTargets(j.URLs)
	if err != nil {
		return nil, err
	}
	if len(targets) == 0 {
		return exec.Command("echo", noHTTPS), nil //nolint:noctx // the runner owns the process and stops it itself, ctx bounds only this preparation
	}
	list := filepath.Join(work, targetsFile)
	if err := os.WriteFile(list, []byte(strings.Join(targets, "\n")+"\n"), 0o600); err != nil {
		return nil, fmt.Errorf("write the targets: %w", err)
	}
	// The proxy comes from job.Job.ProxyAddress, a DNS name or an IP address
	// and a port, and each argument stands alone with no shell between.
	cmd := exec.Command(tool, //nolint:gosec,noctx // gosec G204: see above. noctx: the runner owns the process and stops it itself, ctx bounds only this preparation
		"--quiet",
		"--color", "0",
		"--proxy", net.JoinHostPort(proxyHost, proxyPort),
		// The scan network resolves no names. Egress resolves the targets',
		// and testssl.sh skips its PTR and CAA lookups.
		"--ip", "proxy",
		"--nodns", "min",
		// A directory: each host's results go to a file of their own as the
		// run goes, so a run that is stopped still leaves what it found.
		"--jsonfile", work,
		"--mode", "serial",
		"--file", list,
	)
	cmd.Dir = work
	return cmd, nil
}

// tlsTargets returns host:port for each distinct host and port among the
// https URLs in urls, in the order they first appear, with port 443 where a
// URL names none. Every URL must pass job.ParseStartURL, whose host check
// keeps a target, a word of testssl.sh's command line, from reading as an
// option. Every URL but an https one is left out.
func tlsTargets(urls []string) ([]string, error) {
	targets := make([]string, 0, len(urls))
	seen := make(map[string]bool, len(urls))
	for _, raw := range urls {
		u, err := job.ParseStartURL(raw)
		if err != nil {
			return nil, err
		}
		if u.Scheme != "https" {
			continue
		}
		host := finding.NormalizeHost(u.Hostname())
		// job.ParseStartURL has checked the port is a number from 1 to
		// 65535, and Atoi drops its leading zeros.
		port, err := strconv.Atoi(cmp.Or(u.Port(), "443"))
		if err != nil {
			return nil, fmt.Errorf("start URL %q: the port: %w", raw, err)
		}
		target := net.JoinHostPort(host, strconv.Itoa(port))
		if !seen[target] {
			seen[target] = true
			targets = append(targets, target)
		}
	}
	return targets, nil
}

// Progress returns the host testssl.sh starts on, or the check it starts on,
// as the job's phase.
func (Adapter) Progress(line string) string {
	if line == noHTTPS {
		return noHTTPS
	}
	if m := startLine.FindStringSubmatch(line); m != nil {
		return "testing " + m[1]
	}
	if m := sectionLine.FindStringSubmatch(line); m != nil {
		return strings.ToLower(m[1]) + m[2]
	}
	return ""
}

// ExitOK reports whether code is one testssl.sh ends a finished run with.
// Its man page reserves 242 to 255 for the errors that stop a run. Below
// them, 0 is a clean run, and from 1 up the count of ambiguous results and
// errors a finished run met. In mass testing the run exits 0 even when a host
// could not be tested, and Findings reports those from the host's results.
func (Adapter) ExitOK(code int) bool {
	return code >= 0 && code < firstErrorCode
}

// Findings reads the results testssl.sh left in work, one JSON file per host.
// It returns the findings of every entry it read, with an error for each of
// the job's targets testssl.sh did not test in full: one it could not reach,
// one whose run stopped early, one whose results file ends early, as a run
// that was killed leaves it, and one it left no results for at all.
func (Adapter) Findings(ctx context.Context, j job.Job, work string) ([]finding.Finding, error) {
	targets, err := tlsTargets(j.URLs)
	if err != nil {
		return nil, err
	}
	files, err := resultsFiles(work)
	if err != nil {
		return nil, err
	}
	var (
		found  []finding.Finding
		errs   []error
		tested = make(map[string]bool, len(targets))
	)
	for _, path := range files {
		entries, readErr := readResults(path)
		hostFound, hostErr := hostFindings(ctx, entries)
		found = append(found, hostFound...)
		errs = append(errs, readErr, hostErr)
		for _, e := range entries {
			if host, port, err := e.target(); err == nil {
				tested[net.JoinHostPort(host, port)] = true
			}
		}
	}
	for _, target := range targets {
		if !tested[target] {
			errs = append(errs, fmt.Errorf("testssl.sh left no results for %s", target))
		}
	}
	return found, errors.Join(errs...)
}

// Observe reads the certificates each host served from the results
// testssl.sh left in work: one per cert_fingerprintSHA256 entry, or per
// cert_fingerprintSHA256 <hostCert#n> entry of a host that served several,
// on the host and port the entry is about. A results file it cannot read to
// its end, a fingerprint that is not SHA-256 hex, or an entry on a host and
// port that is not one of the job's targets is an error, so no list read up
// to a cut, or holding a host that is not the job's, reaches the status. A
// run that was stopped still closes its files, and Observe reports the
// certificates it reached, so a job that did not complete may report fewer
// than its hosts serve, as its Status.State shows.
func (Adapter) Observe(_ context.Context, j job.Job, work string) (job.Observations, error) {
	targets, err := tlsTargets(j.URLs)
	if err != nil {
		return job.Observations{}, err
	}
	ours := make(map[string]bool, len(targets))
	for _, t := range targets {
		ours[t] = true
	}
	files, err := resultsFiles(work)
	if err != nil {
		return job.Observations{}, err
	}
	var certs []job.Certificate
	for _, path := range files {
		entries, err := readResults(path)
		if err != nil {
			return job.Observations{}, err
		}
		for _, e := range entries {
			if !servedFingerprint.MatchString(e.ID) {
				continue
			}
			c, err := e.certificate(ours)
			if err != nil {
				return job.Observations{}, err
			}
			certs = append(certs, c)
		}
	}
	return job.Observations{Certificates: certs}, nil
}

// resultsFiles returns the paths of the results files testssl.sh left in
// work, one JSON file per host.
func resultsFiles(work string) ([]string, error) {
	files, err := os.ReadDir(work)
	if err != nil {
		return nil, fmt.Errorf("list the results: %w", err)
	}
	paths := make([]string, 0, len(files))
	for _, f := range files {
		if f.Type().IsRegular() && filepath.Ext(f.Name()) == ".json" {
			paths = append(paths, filepath.Join(work, f.Name()))
		}
	}
	return paths, nil
}

// result is one entry of testssl.sh's flat JSON results, where every value
// is a string. IP is the host testssl.sh was given, a slash, and the address
// it tested, which through a proxy is the host again.
type result struct {
	ID       string `json:"id"`
	IP       string `json:"ip"`
	Port     string `json:"port"`
	Severity string `json:"severity"`
	CVE      string `json:"cve"`
	CWE      string `json:"cwe"`
	Finding  string `json:"finding"`
}

// readResults decodes the entries of one results file, an array of objects.
// A file that ends early returns the entries before the cut with an error.
func readResults(path string) ([]result, error) {
	name := filepath.Base(path)
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open the results: %w", err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat the results: %w", err)
	}
	if info.Size() > maxResultsSize {
		return nil, fmt.Errorf("%s is larger than %d bytes", name, maxResultsSize)
	}
	dec := json.NewDecoder(f)
	if err := expectDelim(dec, '['); err != nil {
		return nil, fmt.Errorf("%s is not a JSON array: %w", name, err)
	}
	var entries []result
	for dec.More() {
		var r result
		if err := dec.Decode(&r); err != nil {
			return entries, fmt.Errorf("%s ends early: %w", name, err)
		}
		entries = append(entries, r)
	}
	if err := expectDelim(dec, ']'); err != nil {
		return entries, fmt.Errorf("%s ends early: %w", name, err)
	}
	return entries, nil
}

// expectDelim reads the next token of dec, which must be want.
func expectDelim(dec *json.Decoder, want json.Delim) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if tok != want {
		return fmt.Errorf("found %v where %v belongs", tok, want)
	}
	return nil
}

// hostFindings turns one host's entries into findings. Each WARN entry is
// logged. The error names each entry that is malformed, the host's FATAL
// entries, and when there is none of those, a run that stopped early.
func hostFindings(ctx context.Context, entries []result) ([]finding.Finding, error) {
	var (
		found   []finding.Finding
		errs    []error
		fatal   []string
		stopped bool
		why     string
		target  string
	)
	for i, e := range entries {
		host, port, err := e.target()
		if err != nil {
			errs = append(errs, err)
			continue
		}
		target = net.JoinHostPort(host, port)
		severity, rated := severities[e.Severity]
		switch {
		case rated:
			f, err := e.finding(host, port, severity)
			if err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", target, err))
				continue
			}
			found = append(found, f)
		case e.Severity == "FATAL":
			fatal = append(fatal, e.Finding)
		case e.Severity == "WARN":
			slog.WarnContext(ctx, "testssl.sh warned", "target", target, "id", e.ID, "warning", e.Finding)
			// testssl.sh stops a host right after the warning that stopped
			// it, then writes this marker. A cancelled run writes it after
			// whatever came last.
			if e.ID == scanTime {
				stopped = true
				if i > 0 && entries[i-1].Severity == "WARN" {
					why = entries[i-1].Finding
				}
			}
		case e.Severity == "OK", e.Severity == "INFO", e.Severity == "DEBUG":
		default:
			errs = append(errs, fmt.Errorf("%s: entry %s has the unknown severity %q", target, e.ID, e.Severity))
		}
	}
	switch {
	case len(fatal) > 0:
		errs = append(errs, fmt.Errorf("testssl.sh could not test %s: %s", target, strings.Join(fatal, ", ")))
	case stopped && why != "":
		errs = append(errs, fmt.Errorf("testssl.sh stopped testing %s early: %s", target, why))
	case stopped:
		errs = append(errs, fmt.Errorf("testssl.sh stopped testing %s early", target))
	}
	return found, errors.Join(errs...)
}

// target returns the host and the port e is about.
func (e result) target() (host, port string, err error) {
	host, _, _ = strings.Cut(e.IP, "/")
	if e.ID == "" || host == "" || e.Port == "" {
		return "", "", fmt.Errorf("an entry lacks its id, host or port: %+v", e)
	}
	return finding.NormalizeHost(host), e.Port, nil
}

// certificate returns e, the fingerprint of a certificate its host served,
// as a job.Certificate, when its host and port are one of targets, each
// host:port as tlsTargets writes it.
func (e result) certificate(targets map[string]bool) (job.Certificate, error) {
	host, port, err := e.target()
	if err != nil {
		return job.Certificate{}, err
	}
	target := net.JoinHostPort(host, port)
	if !targets[target] {
		return job.Certificate{}, fmt.Errorf("entry %s is about %s, which is not one of the job's targets", e.ID, target)
	}
	sum, err := hex.DecodeString(e.Finding)
	if err != nil {
		return job.Certificate{}, fmt.Errorf("%s: entry %s: %w", target, e.ID, err)
	}
	if len(sum) != sha256.Size {
		return job.Certificate{}, fmt.Errorf("%s: entry %s holds %d bytes, not a SHA-256 fingerprint", target, e.ID, len(sum))
	}
	// tlsTargets writes each port as a number, and target is one of them.
	n, err := strconv.Atoi(port)
	if err != nil {
		return job.Certificate{}, fmt.Errorf("%s: the port: %w", target, err)
	}
	return job.Certificate{Host: host, Port: n, SHA256: hex.EncodeToString(sum)}, nil
}

// finding returns e, rated severity, as a finding on https://host:port. The
// tool aligns its text in columns, which collapse to single spaces here.
func (e result) finding(host, port string, severity finding.Severity) (finding.Finding, error) {
	cwe, err := parseCWE(e.CWE)
	if err != nil {
		return finding.Finding{}, fmt.Errorf("entry %s: %w", e.ID, err)
	}
	text := strings.Join(strings.Fields(e.Finding), " ")
	title := e.ID
	if text != "" {
		title += ": " + text
	}
	cves := strings.Fields(e.CVE)
	refs := make([]string, 0, len(cves))
	for _, id := range cves {
		refs = append(refs, cveRecord+url.QueryEscape(id))
	}
	return finding.Finding{
		Scanner:    Name,
		RuleID:     e.ID,
		Host:       host,
		Title:      title,
		Severity:   severity,
		CWE:        cwe,
		References: refs,
		Locations:  []finding.Location{{URL: "https://" + net.JoinHostPort(host, port), Evidence: text}},
	}, nil
}

// parseCWE reads testssl.sh's CWE-<number>, or 0 for none.
func parseCWE(s string) (int, error) {
	if s == "" {
		return 0, nil
	}
	num, ok := strings.CutPrefix(s, "CWE-")
	n, err := strconv.Atoi(num)
	if !ok || err != nil || n < 1 {
		return 0, fmt.Errorf("CWE %q is not CWE-<number>", s)
	}
	return n, nil
}

// Version returns testssl.sh's version, from the banner its --version prints.
func (Adapter) Version(ctx context.Context) (string, error) {
	cmd := exec.CommandContext(ctx, tool, "--version")
	// --version must stand alone on the command line, so colour goes off
	// through the environment.
	cmd.Env = append(os.Environ(), "COLOR=0")
	cmd.WaitDelay = versionWait
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("run %s --version: %w", tool, err)
	}
	m := versionLine.FindSubmatch(out)
	if m == nil {
		return "", errors.New(tool + " --version printed no version")
	}
	return string(m[1]), nil
}

// Check reports whether testssl.sh runs, by asking it for its version.
func (a Adapter) Check(ctx context.Context) error {
	_, err := a.Version(ctx)
	return err
}
