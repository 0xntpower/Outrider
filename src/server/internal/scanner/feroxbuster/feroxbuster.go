// Package feroxbuster is the runner's adapter for feroxbuster, which finds the
// paths a site serves but may not link to by requesting each word of a
// wordlist the image bakes in.
//
// A job runs feroxbuster once over every start URL, which it reads on stdin.
// Every request goes through egress, which also resolves the hosts' names,
// since the scan network resolves none. feroxbuster's own scope, each target's
// host, keeps it to the job's hosts. It writes each response it keeps to a
// JSONL file in the work directory as it goes, so a run that is stopped still
// leaves what it found, and Observe counts those answers and the 403s and
// 429s among them.
//
// A Safe job requests the words of SecLists' common.txt in each start URL's
// directory alone. An Attack job adds those of raft-small-words.txt, which
// lacks many of common.txt's file names, and requests them again in each
// directory it finds, two levels deep. Both send GET alone and
// keep feroxbuster's wildcard filter on, so a catch-all route that answers
// every path is reported once, not once a word. A job with a session leaves
// out the words of a logout path (job.LogoutPath), which would end it.
package feroxbuster

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"outrider/internal/finding"
	"outrider/internal/scanner/job"
	"outrider/internal/scanner/runner"
)

// Name is the scanner's name: OUTRIDER_SCANNER's value in its image, and the
// Scanner of its findings.
const Name = "feroxbuster"

// The rules of feroxbuster's findings.
const (
	// RuleDiscovered is a path the site answered: severity info, no CWE.
	RuleDiscovered = "discovered-path"
	// RuleSensitive is a discovered path whose name marks a backup or
	// configuration file and that the site served with a success: severity
	// medium, CWE 538.
	RuleSensitive = "sensitive-file"
)

const (
	// tool is feroxbuster's command, on the image's PATH.
	tool = "feroxbuster"
	// phase is the job's phase while feroxbuster runs, since it prints
	// nothing that says how far it is.
	phase = "content discovery"
	// wordlistsDir holds the wordlists the image bakes in.
	wordlistsDir = "/wordlists"
	// safeWordlist and attackWordlist, in wordlistsDir, are SecLists'
	// Discovery/Web-Content files of those names. An Attack job takes both.
	safeWordlist   = "common.txt"
	attackWordlist = "raft-small-words.txt"
	// attackDepth is how many directory levels an Attack job requests the
	// wordlist in, the start URL's own included.
	attackDepth = "2"
	// resultsFile, in the work directory, is where feroxbuster writes each
	// response it keeps, and its statistics at the end, as lines of JSON.
	resultsFile = "results.jsonl"
	// versionWait bounds the wait for feroxbuster's output once its context
	// has killed it.
	versionWait = time.Second
	// maxResultsSize bounds what is read of the results file. Each line
	// quotes the response's headers. Of a larger file the findings in its
	// first maxResultsSize bytes count, and the step ends short (shortResults).
	maxResultsSize = 64 << 20
	// maxResultLine bounds one line of the results.
	maxResultLine = 1 << 20
	// sensitiveCWE is CWE-538, insertion of sensitive information into an
	// externally accessible file or directory.
	sensitiveCWE = 538
)

// wordlists names each level's wordlists in wordlistsDir. feroxbuster merges
// several and requests each word once. Attack keeps common.txt, whose file
// names, web.config and .env among them, raft-small-words.txt lacks, so it
// finds every path Safe does.
var wordlists = map[job.Level][]string{
	job.Safe:   {safeWordlist},
	job.Attack: {safeWordlist, attackWordlist},
}

// sensitiveSuffixes end a backup or configuration file's name. A path whose
// last segment, lowercased, ends in one is RuleSensitive.
var sensitiveSuffixes = []string{
	".bak", ".backup", ".old", ".orig", ".save", ".swp", "~", ".sql",
	".zip", ".tar", ".tar.gz", ".tgz", ".gz", ".7z", ".rar",
	".env", ".config", ".conf", ".cfg", ".ini",
}

// versionLine is what feroxbuster's --version prints.
var versionLine = regexp.MustCompile(`feroxbuster (\S+)`)

// Adapter runs feroxbuster for the runner. It holds no state but the
// directory of its wordlists, so it is safe for concurrent use.
type Adapter struct {
	wordlists string
}

// New returns the feroxbuster adapter, with the image's wordlists.
func New() Adapter {
	return Adapter{wordlists: wordlistsDir}
}

// Steps returns j's one step: feroxbuster over the job's URLs, to the job's
// deadline. It refuses a job it cannot build the command of.
func (a Adapter) Steps(j job.Job) ([]runner.Step, error) {
	args, targets, err := a.args(j)
	if err != nil {
		return nil, err
	}
	return []runner.Step{{
		Name:  tool,
		Phase: phase,
		Share: 1,
		Command: func(_ context.Context, work string, _ time.Time) (*exec.Cmd, error) {
			lists, err := a.wordlistArgs(j, work)
			if err != nil {
				return nil, err
			}
			// The arguments are this adapter's own flags and the job's values,
			// checked by args, each an argument of its own with no shell
			// between. The results open with feroxbuster's configuration,
			// session included, and stay in work/, which the runner removes
			// with the job.
			cmd := exec.Command(tool, slices.Concat(args, lists, []string{"--output", filepath.Join(work, resultsFile)})...) //nolint:gosec,noctx // gosec G204: see above. noctx: the runner owns the process and stops it itself
			// feroxbuster saves its state, session included, to its working
			// directory on SIGINT. The runner stops it with SIGTERM, which
			// ends it at once and saves nothing, and work/ goes either way.
			cmd.Dir = work
			cmd.Stdin = strings.NewReader(targets)
			return cmd, nil
		},
		Progress: func(string) string { return "" },
		ExitOK:   a.ExitOK,
		Short:    shortResults,
	}}, nil
}

// shortResults reports a run whose results in work are larger than the
// maxResultsSize bytes Findings reads, so a path the run found past them is
// missing from the findings.
func shortResults(work string) error {
	stat, err := os.Stat(filepath.Join(work, resultsFile))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("stat the results: %w", err)
	}
	if stat.Size() > maxResultsSize {
		return fmt.Errorf("its results hold %d bytes, and only the findings in their first %d count", stat.Size(), maxResultsSize)
	}
	return nil
}

// args returns feroxbuster's arguments for j but its wordlists and its
// output file, and its URLs as --stdin reads them, one per line.
func (Adapter) args(j job.Job) (args []string, targets string, err error) {
	if _, ok := wordlists[j.Level]; !ok {
		return nil, "", fmt.Errorf("the job's level %v is not one feroxbuster runs", j.Level)
	}
	proxyHost, proxyPort, err := j.ProxyAddress()
	if err != nil {
		return nil, "", err
	}
	if j.Rate.RequestsPerSecond < 1 || j.Rate.Concurrency < 1 {
		return nil, "", fmt.Errorf("the job's rate of %d requests a second at a concurrency of %d is not positive",
			j.Rate.RequestsPerSecond, j.Rate.Concurrency)
	}
	targets, err = targetLines(j.URLs)
	if err != nil {
		return nil, "", err
	}
	args = []string{"--stdin"}
	if j.Level == job.Attack {
		args = append(args, "--depth", attackDepth)
	} else {
		args = append(args, "--no-recursion")
	}
	args = append(args,
		// Every request goes through egress, and no scanner checks a
		// certificate.
		"--proxy", "http://"+net.JoinHostPort(proxyHost, proxyPort),
		"--insecure",
		// The rate limit holds each directory's scan, so one directory at a
		// time keeps the job's rate the total, but for short bursts as each
		// directory starts, which expect.toml measures.
		"--rate-limit", strconv.Itoa(j.Rate.RequestsPerSecond),
		"--threads", strconv.Itoa(j.Rate.Concurrency),
		"--scan-limit", "1",
		// Only guessed paths, never those the site's pages link to, which
		// the crawlers find.
		"--dont-extract-links",
		"--json",
		// No banner, and so no update check, which the banner makes.
		"--silent",
	)
	// One argument a header, joined to its flag, since a name may start with
	// a hyphen, which feroxbuster would read as a flag. job.ValidateHeaders
	// has checked the session, and feroxbuster splits each at its first colon.
	for _, h := range j.Headers {
		args = append(args, "--headers="+h.Name+": "+h.Value)
	}
	return args, targets, nil
}

// wordlistArgs returns a --wordlist for each of the wordlists of j's level.
// A job with a session reads a copy of each in work, without the words
// job.LogoutPath matches as a path, such as common.txt's lat_signout, logoff,
// logout, signoff and signout: many sites end the session on a GET of one.
// work goes with the job.
func (a Adapter) wordlistArgs(j job.Job, work string) ([]string, error) {
	names := wordlists[j.Level]
	args := make([]string, 0, 2*len(names))
	for _, name := range names {
		list := filepath.Join(a.wordlists, name)
		if len(j.Headers) > 0 {
			kept := filepath.Join(work, name)
			if err := withoutLogout(list, kept); err != nil {
				return nil, err
			}
			list = kept
		}
		args = append(args, "--wordlist", list)
	}
	return args, nil
}

// withoutLogout writes the wordlist at src to dst, but each word that
// job.LogoutPath matches as a path. The image's lists are small, so each is
// read whole.
func withoutLogout(src, dst string) error {
	b, err := os.ReadFile(src)
	if err != nil {
		return fmt.Errorf("read the wordlist: %w", err)
	}
	var kept strings.Builder
	kept.Grow(len(b))
	for line := range strings.Lines(string(b)) {
		if !job.LogoutPath.MatchString("/" + strings.TrimRight(line, "\r\n")) {
			kept.WriteString(line)
		}
	}
	if err := os.WriteFile(dst, []byte(kept.String()), 0o600); err != nil {
		return fmt.Errorf("write the wordlist: %w", err)
	}
	return nil
}

// targetLines returns the job's URLs as --stdin reads them, one per line.
// Each must pass job.ParseStartURL.
func targetLines(urls []string) (string, error) {
	if len(urls) == 0 {
		return "", errors.New("the job names no URL")
	}
	var b strings.Builder
	for _, raw := range urls {
		u, err := job.ParseStartURL(raw)
		if err != nil {
			return "", err
		}
		b.WriteString(u.String())
		b.WriteByte('\n')
	}
	return b.String(), nil
}

// ExitOK reports whether code is the one feroxbuster ends a finished run
// with. It exits 1 on an error, and on SIGINT once it saved its state.
func (Adapter) ExitOK(code int) bool {
	return code == 0
}

// result is the part of one line of feroxbuster's results that Findings and
// Observe take, and the line's number. The response's headers, which can echo
// what the request sent, are never read, nor is the configuration line the
// results open with, which holds the session.
type result struct {
	Type          string `json:"type"`
	URL           string `json:"url"`
	OriginalURL   string `json:"original_url"`
	Wildcard      bool   `json:"wildcard"`
	Status        int    `json:"status"`
	Method        string `json:"method"`
	ContentLength int64  `json:"content_length"`
	line          int
}

// minBlockRun is the fewest answers in a row, each a 403 or a 429, that are a
// block rather than paths the site refused. feroxbuster learns the site's
// answer to a missing path from its probes as each directory starts, and
// filters it. A site that starts refusing every request after that, as a WAF
// or a challenge does once it blocks the scan, turns each word left into a
// 403 in the results, thousands on a real site, while the paths a site
// refuses by a rule the probes did not learn are few and seldom all in a
// row. feroxbuster's own auto-bail waits for 50 requests before it judges a
// directory by its 403s.
const minBlockRun = 50

// Findings reads the paths feroxbuster found from the results it left in
// work, one finding of RuleDiscovered or RuleSensitive per response that shows
// a path exists, merged by finding.Collapse into one a rule and host. A run of
// minBlockRun or more answers in a row that are each a 403 or a 429 is a
// block, and none of its answers is a finding, though Observe counts each. A
// missing file is a run that found nothing. It reads the results as responses
// does, and returns the findings of every line it read, with an error for
// each line it could not read or take.
func (Adapter) Findings(_ context.Context, _ job.Job, work string) ([]finding.Finding, error) {
	rs, err := responses(work)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	errs := []error{err}
	walled := blockRuns(rs)
	var found []finding.Finding
	for i := range rs {
		if walled[i] {
			continue
		}
		f, ok, err := rs[i].finding()
		if err != nil {
			errs = append(errs, fmt.Errorf("%s, line %d: %w", resultsFile, rs[i].line, err))
			continue
		}
		if ok {
			found = append(found, f)
		}
	}
	return finding.Collapse(found), errors.Join(errs...)
}

// Observe counts the answers feroxbuster kept in its results in work, read as
// responses reads them: each response, the start URL's own among them, and
// of those the 403s, a Cloudflare challenge among them, and the 429s as
// blocked. It counts the response lines alone, which a run the runner stopped
// leaves as a finished one does, since feroxbuster writes and flushes each
// line as it goes, while its statistics come only at the end of a finished
// run.
//
// The counts leave out the answers feroxbuster's wildcard filter dropped, the
// page its probes learned as the site's answer to a missing path, so a site
// that answers 403 to every path it lacks, as S3 behind CloudFront does,
// counts its real paths and few blocked answers. That filter is also the
// counts' limit. A site that answers every path, its start URL too, with one
// challenge page leaves no answer at all, since the probes learned the page:
// feroxbuster 2.14.0 writes none of its wildcard decisions to its results,
// and its statistics count each status's answers filtered or not, so the
// results cannot tell that site from S3. Its counts are then zero, which show
// nothing either way, and the block shows in ZAP's counts and in the scan's
// probes of its start URLs. A block that starts after a directory's probes
// counts each answer the rest of that directory gets, a 403 each, but a
// directory whose probes ran during the block learns its page and leaves its
// answers out, so a block that starts as a directory ends shows little here.
//
// A missing results file, or a line it cannot read, is an error, never a run
// that got no answers.
func (Adapter) Observe(_ context.Context, _ job.Job, work string) (job.Observations, error) {
	rs, err := responses(work)
	if err != nil {
		return job.Observations{}, err
	}
	a := job.Answers{Total: len(rs)}
	for i := range rs {
		if blocked(rs[i].Status) {
			a.Blocked++
		}
	}
	return job.Observations{Answers: &a}, nil
}

// responses returns the response lines of the results feroxbuster left in
// work, in the order it wrote them, each with its line number, but those it
// marks as its wildcard, which are no answer of the site's. Of a file larger
// than maxResultsSize it reads the lines in the first maxResultsSize bytes,
// and leaves out the line the limit cuts, since the step says the run ended
// short (shortResults). Its error joins one for each line that is not JSON,
// and one for a line over maxResultLine, which ends the read. A missing file
// is an error that wraps fs.ErrNotExist.
func responses(work string) ([]result, error) {
	f, err := os.Open(filepath.Join(work, resultsFile))
	if err != nil {
		return nil, fmt.Errorf("open the results: %w", err)
	}
	defer f.Close()
	stat, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat the results: %w", err)
	}
	var (
		rs   []result
		errs []error
	)
	lines := bufio.NewScanner(io.LimitReader(f, maxResultsSize))
	lines.Buffer(nil, maxResultLine)
	if stat.Size() > maxResultsSize {
		lines.Split(dropCutLine)
	}
	for n := 1; lines.Scan(); n++ {
		var r result
		if err := json.Unmarshal(lines.Bytes(), &r); err != nil {
			errs = append(errs, fmt.Errorf("%s, line %d: not a JSON object: %w", resultsFile, n, err))
			continue
		}
		if r.Type == "response" && !r.Wildcard {
			r.line = n
			rs = append(rs, r)
		}
	}
	if err := lines.Err(); err != nil {
		errs = append(errs, fmt.Errorf("read %s: %w", resultsFile, err))
	}
	return rs, errors.Join(errs...)
}

// dropCutLine splits lines as bufio.ScanLines does, but drops the last line
// when no line break ends it: the end of what responses reads of a file
// larger than maxResultsSize, where the limit cuts that line.
func dropCutLine(data []byte, atEOF bool) (int, []byte, error) {
	if atEOF && len(data) > 0 && bytes.IndexByte(data, '\n') < 0 {
		return len(data), nil, nil
	}
	return bufio.ScanLines(data, atEOF)
}

// blockRuns reports which of rs, the answers in the order feroxbuster wrote
// them, lie in a run of minBlockRun or more answers in a row that are each a
// 403 or a 429.
func blockRuns(rs []result) []bool {
	in := make([]bool, len(rs))
	start := 0
	for i := range len(rs) + 1 {
		if i < len(rs) && blocked(rs[i].Status) {
			continue
		}
		if i-start >= minBlockRun {
			for k := start; k < i; k++ {
				in[k] = true
			}
		}
		start = i + 1
	}
	return in
}

// blocked reports whether status is an answer that refused the request: a
// 403, as a Cloudflare challenge is, or a 429.
func blocked(status int) bool {
	return status == http.StatusForbidden || status == http.StatusTooManyRequests
}

// finding returns the finding of r, and whether it is one: a response that
// shows a path exists. The response to a start URL itself, which feroxbuster
// requests first and names its own original URL, found nothing.
func (r *result) finding() (finding.Finding, bool, error) {
	if r.URL == r.OriginalURL || !discovered(r.Status) {
		return finding.Finding{}, false, nil
	}
	u, err := url.Parse(r.URL)
	if err != nil || u.Hostname() == "" {
		return finding.Finding{}, false, fmt.Errorf("the response's URL %q is not a URL with a host", r.URL)
	}
	if r.Method == "" {
		return finding.Finding{}, false, fmt.Errorf("the response to %s names no method", r.URL)
	}
	f := finding.Finding{
		Scanner:     Name,
		RuleID:      RuleDiscovered,
		Host:        finding.NormalizeHost(u.Hostname()),
		Title:       "Discovered path",
		Severity:    finding.Info,
		Description: "feroxbuster requested this path from its wordlist and the site answered it with a success, a redirect or a refusal of access, not as missing, whether or not a page links to it.",
		Locations: []finding.Location{{
			URL:      r.URL,
			Method:   r.Method,
			Evidence: "HTTP " + strconv.Itoa(r.Status) + ", " + strconv.FormatInt(r.ContentLength, 10) + " bytes",
		}},
	}
	// A refusal or a redirect of a sensitive name is often a rule that
	// matches the name, such as nginx's deny of dotfiles, Apache's of .ht*
	// or a WAF's, which answers whether the file exists or not and which the
	// wildcard probes, carrying no such name, never learn. A redirect of a
	// backup's name often leads to a login page. Only a file the site serves
	// is reported as sensitive.
	if sensitive(u.Path) && success(r.Status) {
		f.RuleID = RuleSensitive
		f.Title = "Backup or configuration file"
		f.Severity = finding.Medium
		f.CWE = sensitiveCWE
		f.Description = "feroxbuster found a file whose name marks it as a backup, an archive or a configuration file, which can hold source code, credentials or settings the site never meant to serve."
		f.Solution = "Remove backup and configuration files from the web root, or deny access to them."
	}
	return f, true, nil
}

// discovered reports whether status shows the path exists: a success, a
// redirect, which for a directory is often to the same path with a slash, or
// a refusal of access to something that is there. 404 and 405 say it is not,
// and 429 and 5xx answers say nothing about it.
func discovered(status int) bool {
	switch status {
	case 301, 302, 307, 308, 401, 403:
		return true
	}
	return success(status)
}

// success reports whether status is a 2xx, an answer that served the path.
func success(status int) bool {
	return status >= 200 && status < 300
}

// sensitive reports whether path's last segment, lowercased, ends in one of
// sensitiveSuffixes. A path that ends in a slash names a directory, never a
// file.
func sensitive(path string) bool {
	name := strings.ToLower(path[strings.LastIndexByte(path, '/')+1:])
	return name != "" && slices.ContainsFunc(sensitiveSuffixes, func(s string) bool {
		return strings.HasSuffix(name, s)
	})
}

// Version returns feroxbuster's version, from what its --version prints.
func (Adapter) Version(ctx context.Context) (string, error) {
	cmd := exec.CommandContext(ctx, tool, "--version")
	cmd.WaitDelay = versionWait
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("run %s --version: %w", tool, err)
	}
	m := versionLine.FindSubmatch(out)
	if m == nil {
		return "", errors.New(tool + " --version printed no version")
	}
	return string(m[1]), nil
}

// Check reports whether feroxbuster runs, by asking it for its version, and
// whether both wordlists can be read.
func (a Adapter) Check(ctx context.Context) error {
	if _, err := a.Version(ctx); err != nil {
		return err
	}
	for _, name := range []string{safeWordlist, attackWordlist} {
		f, err := os.Open(filepath.Join(a.wordlists, name))
		if err != nil {
			return fmt.Errorf("the wordlist: %w", err)
		}
		if err := f.Close(); err != nil {
			return fmt.Errorf("the wordlist %s: %w", name, err)
		}
	}
	return nil
}
