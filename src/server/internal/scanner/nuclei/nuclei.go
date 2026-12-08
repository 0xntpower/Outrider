// Package nuclei is the runner's adapter for nuclei, which runs the HTTP
// templates of the nuclei-templates release baked into its image against the
// URLs a job names, and for katana, which crawls them first at Attack.
//
// A Safe job runs nuclei alone, once over every start URL, to the job's
// deadline. An Attack job runs four steps, each on its share of the time
// left: katana crawls every start URL in the image's Chromium and keeps the
// requests it made and found in the work directory, nuclei's key templates
// fetch the pages and scripts it found and look for leaked keys, its DAST
// templates fuzz the parameters of the URLs the crawl found, and nuclei runs
// once over every start URL. Every request goes through egress, which also
// resolves the hosts' names, since the scan network resolves none. Neither
// tool fetches templates or checks for updates. Each nuclei run's findings
// land in a JSONL file of its own in the work directory as it finds them, so
// a run that is stopped still leaves what it found.
//
// A Safe job leaves out the intrusive, dos and fuzz templates and every
// out-of-band check. An Attack job runs the intrusive templates and the
// out-of-band checks, which reach nuclei's interactsh servers through egress,
// since egress admits them for an attack scan alone, and its crawl, in a job
// without a session, fills in and submits forms. Neither runs the few
// templates that reach outside every scan's scope (offScopeTemplates).
package nuclei

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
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
const Name = "nuclei"

const (
	// tool is nuclei's command, on the image's PATH.
	tool = "nuclei"
	// templatesDir holds the templates the image bakes in, the only ones a
	// run loads.
	templatesDir = "/templates"
	// targetsFile, in the work directory, lists the job's URLs, one per line,
	// as nuclei's -l reads them.
	targetsFile = "targets.txt"
	// resultsFile, in the work directory, is where nuclei writes each finding
	// as a line of JSON.
	resultsFile = "results.jsonl"
	// statsInterval is how often, in seconds, nuclei prints its statistics,
	// which Progress reads.
	statsInterval = "5"
	// versionWait bounds the wait for nuclei's output once its context has
	// killed it.
	versionWait = time.Second
	// maxResultsSize bounds each results file. Its findings quote the
	// templates, and a larger file is an error, never a truncated read.
	maxResultsSize = 64 << 20
	// scanPhase is the phase of nuclei's own run, over the start URLs, which
	// names it apart from the key check and the fuzzing.
	scanPhase = "scanning the start URLs"
	// minKey is the shortest key, its edges trimmed, that sessionKey looks
	// for inside the session's values. Every key format a key template
	// matches is longer, and a shorter match is a word such as "Key:", which
	// a value may hold by chance.
	minKey = 8
	// keyEdges are the characters a key template's pattern takes in around a
	// key: the quote, space or separator it ends at.
	keyEdges = " \t\r\n'\"`;|,"
)

// excludedTags are the template tags each level leaves out. Neither level
// runs the fuzz templates, which nuclei itself leaves out unless asked: they
// walk wordlists, one of them of 100,000 WordPress plugin paths, which no
// scan's deadline fits.
var excludedTags = map[job.Level]string{
	job.Safe:   "intrusive,dos,fuzz",
	job.Attack: "dos,fuzz",
}

// offScopeTemplates are the templates, by id, that send a request to a host
// or port no start URL names, whatever the target: to the target on a fixed
// port of their own, or to a third party with the target's name in it.
// Egress refuses such a request unless a start URL names that host and port.
// A fixed-port one is on the target's own host, so each of those would list
// the target among the site's other hosts in nearly every scan, a hint that
// would mean nothing. A third party's host is another site's, which a scan
// lists apart. Neither level runs any of them, and the few of them that also
// check a path on the target's own port lose that check. smoke fails on a
// refusal of either kind in its scan of the test target, which is how a
// templates release that adds one shows it. The Attack-only ones were found
// by reading the templates, since smoke scans at Safe.
var offScopeTemplates = []string{
	// The target on a port of the template's own.
	"CVE-2018-8024",               // 4040
	"CVE-2024-6396",               // 43800, after two requests on the target's port
	"apache-mesos-panel",          // 5050
	"apachespark-ui-exposed",      // 4040
	"hpe-autopass-panel",          // 5814
	"milvus-detect",               // 9091
	"novnc-login-panel",           // 6080
	"openshift-oauth-proxy-panel", // 9001
	"unifi-nfc-credentials",       // 9780
	"versa-director-api",          // 9182
	"unifi-create-user",           // 9780, Attack only
	// A third party, sent the target's name or the scanner's address.
	"azure-domain-tenant", // login.microsoftonline.com
	"rdap-whois",          // www.rdap.net
	"CVE-2023-34362",      // checkip.amazonaws.com, Attack only
}

// plainHTTPTemplates are the templates that reach the target over plain HTTP,
// or on port 80, whatever start URL they are given. A scan with a session
// runs over HTTPS only (its scope leaves port 80 out and refuses plain HTTP),
// so a session job leaves them out as it does offScopeTemplates, for the
// same reason. A job without a session runs them.
var plainHTTPTemplates = []string{
	"exposed-docker-api",                // http://<target>/version
	"anonymous-distribution-point-sccm", // <target>:80 when the target's own port has no SCCM share
}

// digestAuthTemplates are the templates that log in with HTTP digest
// authentication (digest-username). nuclei sends their requests through its
// digest client, which drops the -H headers, so in a session job they would
// reach the site without the owner's session: unauthenticated requests the
// owner did not ask for. A session job leaves them out. A job without a
// session runs them. These are every template of the pinned release that
// sets digest-username, and the contract test, which fails a session job
// whose requests lack the session, is how a release that adds one shows it.
var digestAuthTemplates = []string{
	"CVE-2017-5689",         // Intel AMT, digest login as admin
	"wildfly-default-login", // WildFly's management console, digest login as admin
}

// sessionlessTemplates are the templates whose requests nuclei's unsafe
// client sends, whole or in part, without the -H headers: it writes them into
// a raw request after its first Host line alone (raw.TryFillCustomHeaders).
// Two send a request with no Host line, and one pipelines a second request
// after the first one's body. In a session job those requests would reach
// the site without the owner's session, so a session job leaves the three
// out, as it does digestAuthTemplates. A job without a session runs them.
// They send nothing to a host without a dot, which nuclei's URL parser reads
// as a path, so the contract test's target never shows them: a run against
// a dotted name of the test target did, and each was confirmed there alone.
var sessionlessTemplates = []string{
	"directory-listing-no-host-header", // GET / HTTP/1.0 with no Host line
	"internal-ip-disclosure",           // GET / HTTP/1.0 with no Host line
	"CVE-2022-22536",                   // a GET / pipelined after an 82 KB body
}

// logoutTemplates are the templates that request a path and query
// job.LogoutPath matches, on whatever target they run, most of them to try
// the redirect or script a logout page's parameter takes. Many sites end the
// session on any request to one, and the rest of a session job would run
// logged out, so a session job leaves them out. A job without a session runs
// them. These are every template of the pinned release whose request names
// one, found by matching the pattern against the request paths of every
// template, a javascript template's http request included, and one that
// requests a link it reads from the page, which the contract test showed
// when the test target's home page linked /logout. That test, which fails a
// session job that requests a logout path, is how a release that adds one
// shows it.
var logoutTemplates = []string{
	"CVE-2008-7269",            // /api.php?action=logout&forward=
	"CVE-2011-5252",            // /orchard/Users/Account/LogOff?ReturnUrl=
	"CVE-2016-7552",            // /cgi-bin/logoff.cgi
	"CVE-2017-5871",            // /web/session/logout?redirect=
	"CVE-2020-26836",           // /sap/public/bc/icf/logoff?redirecturl=
	"CVE-2020-9043",            // /wp-login.php?action=logout&_wpnonce=
	"CVE-2021-34370",           // /ssoAdapter/logoutAction.do?servProvCode=
	"CVE-2021-39501",           // /index.php?m=user&c=Users&a=logout&referurl=
	"CVE-2021-41826",           // /auth/logout?continue=
	"CVE-2022-0597",            // /api/logout?redirect_to=
	"CVE-2022-0666",            // /api/logout?redirect_to=
	"CVE-2022-0678",            // /demo/api/logout?redirect_to=
	"CVE-2022-0869",            // /user/logout?next=
	"CVE-2022-32195",           // /logout?next=
	"CVE-2022-38463",           // /logout_redirect.do?sysparm_url=
	"CVE-2022-45917",           // /shib_logout.php?action=logout&return=
	"CVE-2023-24488",           // /oauth/idp/logout?post_logout_redirect_uri=
	"CVE-2023-2822",            // /cas/logout?url=
	"CVE-2023-30212",           // /client/manage/ourphp_out.php?ourphp_admin=logout&out=
	"CVE-2024-21641",           // /logout?return=
	"CVE-2024-37656",           // /bbs/logout.php?url=
	"CVE-2024-47308",           // POST /wp-json/templately/v1/logout
	"CVE-2025-12101",           // POST /cgi/logout, a javascript template's http request
	"CVE-2025-29927",           // a link it reads from the start URL's page, a logout link among them
	"CVE-2026-130765",          // /oauth2/sign_out?rd=, after a first request matched
	"cisco-implant-detect",     // POST /webui/logoutconfirm.html?logon_hash=1
	"shibboleth-open-redirect", // /Shibboleth.sso/Logout?return=
}

// severities maps nuclei's severities onto finding's. A template of unknown
// severity, or none, is information.
var severities = map[string]finding.Severity{
	"critical": finding.Critical,
	"high":     finding.High,
	"medium":   finding.Medium,
	"low":      finding.Low,
	"info":     finding.Info,
	"unknown":  finding.Info,
	"":         finding.Info,
}

// versionLine is the line of nuclei's -version output that names its version.
var versionLine = regexp.MustCompile(`Nuclei Engine Version: v?(\S+)`)

// crawlerVersionLine is the line of katana's -version output that names its
// version.
var crawlerVersionLine = regexp.MustCompile(`Current version: v?(\S+)`)

// Adapter runs nuclei for the runner. It holds no state, so it is safe for
// concurrent use.
type Adapter struct{}

// New returns the nuclei adapter.
func New() Adapter {
	return Adapter{}
}

// Steps returns j's steps. A Safe job runs the nuclei run Command prepares
// alone, to the job's deadline. An Attack job crawls with katana on a fifth
// of its time, checks the crawled pages for keys on a tenth of what is left,
// fuzzes the crawled parameters on a quarter of what is left then, and runs
// Command's nuclei to the deadline, last, so it also gets the time of a
// fuzzing the crawl left nothing to fuzz. katana cannot crawl at Safe: its
// headless crawl clicks every <input type="submit"> it finds, which submits
// the form around it, and its standard engine sends a POST, PUT or PATCH for
// each htmx attribute that names one and asks the proxy for
// http://burpsuite/ to see whether it is Burp Suite, a refusal on every scan.
// The key check and the fuzzing read the crawl, so they run at Attack alone.
func (a Adapter) Steps(j job.Job) ([]runner.Step, error) {
	run := runner.Step{
		Name:  tool,
		Phase: scanPhase,
		Share: 1,
		Command: func(ctx context.Context, work string, _ time.Time) (*exec.Cmd, error) {
			return a.Command(ctx, j, work)
		},
		Progress: phased(scanPhase),
		ExitOK:   a.ExitOK,
	}
	if j.Level != job.Attack {
		return []runner.Step{run}, nil
	}
	return []runner.Step{crawlStep(j), keysStep(j), dastStep(j), run}, nil
}

// Command writes the job's URLs to the work directory and returns the nuclei
// run that scans them through the job's proxy, with the job's session on
// every request.
func (Adapter) Command(_ context.Context, j job.Job, work string) (*exec.Cmd, error) {
	tags, ok := excludedTags[j.Level]
	if !ok {
		return nil, fmt.Errorf("the job's level %v is not one nuclei runs", j.Level)
	}
	leftOut := offScopeTemplates
	if len(j.Headers) > 0 {
		leftOut = slices.Concat(offScopeTemplates, plainHTTPTemplates, digestAuthTemplates, sessionlessTemplates, logoutTemplates)
	}
	list, err := writeTargets(work, j.URLs)
	if err != nil {
		return nil, err
	}
	extra := []string{
		// The baked-in templates alone, and of those the HTTP ones. nuclei
		// 3.11.1's headless engine looks up each page's host itself and
		// denies the page when the lookup fails (protocolstate's
		// ValidateNFailRequest, through networkpolicy's ValidateHost), and the
		// scan network resolves no names by design. It also reads a host
		// without a dot as a path. Browser coverage comes from katana's crawl
		// in this job and ZAP's Client Spider instead, both at Attack alone.
		"-t", templatesDir,
		"-pt", "http",
		"-etags", tags,
		"-eid", strings.Join(leftOut, ","),
		// Statistics as JSON for Progress.
		"-sj",
		"-si", statsInterval,
	}
	if j.Level == job.Safe {
		extra = append(extra, "-ni")
	}
	return scanCommand(j, work, list, resultsFile, extra...)
}

// scanCommand returns the nuclei run over the URLs listed in list, through
// the job's proxy at the job's rate, with the job's session on every
// request, that writes each finding to out in work as a line of JSON. extra
// are the run's own flags, the templates it runs among them.
func scanCommand(j job.Job, work, list, out string, extra ...string) (*exec.Cmd, error) {
	proxyHost, proxyPort, err := j.ProxyAddress()
	if err != nil {
		return nil, err
	}
	if err := checkRate(j.Rate); err != nil {
		return nil, err
	}
	args := slices.Concat([]string{
		"-l", list,
		// Every request goes through egress, interactsh's included.
		"-p", "http://" + net.JoinHostPort(proxyHost, proxyPort),
		"-pi",
		"-rl", strconv.Itoa(j.Rate.RequestsPerSecond),
		// -c templates run at once, and -rl bounds only how many requests
		// start each second. Each template takes one host and one payload at
		// a time, so no more than -c requests are in flight, which matters
		// most against a slow site. A template that sets its own threads
		// keeps them, as no flag overrides that.
		"-c", strconv.Itoa(j.Rate.Concurrency),
		"-bs", "1",
		"-pc", "1",
		// Each finding as a line of JSON, without the requests and responses
		// that carry the session.
		"-j",
		"-o", filepath.Join(work, out),
		"-or",
		// No update check, which would also fetch templates, and no colour.
		"-duc",
		"-nc",
	}, extra, sessionArgs(j.Headers))
	// The arguments are this adapter's own flags and the job's values,
	// checked above, each an argument of its own with no shell between.
	cmd := exec.Command(tool, args...) //nolint:gosec,noctx // gosec G204: see above. noctx: the runner owns the process and stops it itself, ctx bounds only this preparation
	cmd.Dir = work
	// nuclei prints each finding, curl command included, as well as writing
	// it to the results. Its -rd stops at ', ", & or a line break, and its
	// JSON escapes <, > and &, so a session value holding any of them would
	// reach the runner's log in part. DISABLE_STDOUT keeps the findings to the
	// results, which the runner removes with work/. Statistics and log lines
	// go to stderr as before.
	cmd.Env = append(os.Environ(), "DISABLE_STDOUT=true")
	return cmd, nil
}

// checkRate refuses a job's rate whose requests a second or concurrency is
// not positive.
func checkRate(r job.Rate) error {
	if r.RequestsPerSecond < 1 || r.Concurrency < 1 {
		return fmt.Errorf("the job's rate of %d requests a second at a concurrency of %d is not positive",
			r.RequestsPerSecond, r.Concurrency)
	}
	return nil
}

// writeTargets writes urls to targetsFile in work, as targetLines gives
// them, and returns the file's path, which nuclei's -l and katana's -list
// read.
func writeTargets(work string, urls []string) (string, error) {
	targets, err := targetLines(urls)
	if err != nil {
		return "", err
	}
	return writeList(work, targetsFile, targets)
}

// writeList writes lines, one URL a line, to name in work and returns the
// file's path.
func writeList(work, name string, lines []string) (string, error) {
	list := filepath.Join(work, name)
	if err := os.WriteFile(list, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		return "", fmt.Errorf("write %s: %w", name, err)
	}
	return list, nil
}

// targetLines returns the job's URLs as nuclei's -l reads them, a line each.
// Each must pass job.ParseStartURL.
func targetLines(urls []string) ([]string, error) {
	if len(urls) == 0 {
		return nil, errors.New("the job names no URL")
	}
	lines := make([]string, 0, len(urls))
	for _, raw := range urls {
		u, err := job.ParseStartURL(raw)
		if err != nil {
			return nil, err
		}
		lines = append(lines, u.String())
	}
	return lines, nil
}

// sessionArgs returns one -H per session header, and a -rd that has nuclei
// redact them in the curl command, matched URL, request and response of each
// finding it writes. The runner has checked the session with
// job.ValidateHeaders, which refuses what -H would send changed.
func sessionArgs(h job.Headers) []string {
	if len(h) == 0 {
		return nil
	}
	args := make([]string, 0, 2*len(h)+2)
	names := make([]string, 0, len(h))
	for _, hd := range h {
		names = append(names, hd.Name)
		args = append(args, "-H", hd.Name+": "+hd.Value)
	}
	return append(args, "-rd", strings.Join(names, ","))
}

// stats is the part of nuclei's statistics line that Progress reads. nuclei
// prints every number as a string.
type stats struct {
	Percent string `json:"percent"`
	Total   string `json:"total"`
}

// Progress returns how far nuclei is through its requests, from the
// statistics line it prints every few seconds. Each step of nuclei's puts its
// phase in front of it (phased).
func (Adapter) Progress(line string) string {
	if !strings.HasPrefix(line, "{") {
		return ""
	}
	var s stats
	if err := json.Unmarshal([]byte(line), &s); err != nil {
		return ""
	}
	percent, perr := strconv.Atoi(s.Percent)
	total, terr := strconv.Atoi(s.Total)
	if perr != nil || terr != nil {
		return ""
	}
	return strconv.Itoa(percent) + "% of " + strconv.Itoa(total) + " requests"
}

// ExitOK reports whether code is the one nuclei ends a finished run with.
// nuclei exits 1 on every error that stops it.
func (Adapter) ExitOK(code int) bool {
	return code == 0
}

// result is the part of one line of nuclei's JSONL output that a finding
// takes. The request, the response and the curl command, which carry the
// session, are never read. Template, the template's path under templatesDir,
// TemplatePath, its whole path, and Extracted, what its extractors took from
// the response, serve sessionKey alone and never reach a finding, so a key a
// template found stays out of the database.
type result struct {
	Template     string   `json:"template"`
	TemplatePath string   `json:"template-path"`
	TemplateID   string   `json:"template-id"`
	Info         info     `json:"info"`
	MatcherName  string   `json:"matcher-name"`
	MatchedAt    string   `json:"matched-at"`
	Extracted    []string `json:"extracted-results"`
}

// info is the template's own description of what it finds.
type info struct {
	Name           string         `json:"name"`
	Description    string         `json:"description"`
	Remediation    string         `json:"remediation"`
	Reference      []string       `json:"reference"`
	Severity       string         `json:"severity"`
	Classification classification `json:"classification"`
}

type classification struct {
	CWEID []string `json:"cwe-id"`
}

// Findings reads the findings each of the job's nuclei runs left in work, a
// file each: nuclei's own run, and at Attack the key check and the fuzzing.
// It leaves out a key template's result that may be the job's own session
// (sessionKey). A missing file is a run that found nothing or never ran. It
// returns the findings of every line it read, with an error for each
// malformed line, and for a file that ends early, as a run that was killed
// may leave it.
func (Adapter) Findings(_ context.Context, j job.Job, work string) ([]finding.Finding, error) {
	redact := runner.Redactor(j.Headers)
	files := []string{resultsFile, keysFile, dastFile}
	var found []finding.Finding
	errs := make([]error, 0, len(files))
	for _, name := range files {
		results, err := readResults(work, name, func(r result) bool { return !r.sessionKey(j.Headers, redact) })
		found = append(found, results...)
		errs = append(errs, err)
	}
	return found, errors.Join(errs...)
}

// readResults reads the findings of the results file name in work whose
// result keep takes, as Findings describes.
func readResults(work, name string, keep func(result) bool) ([]finding.Finding, error) {
	f, err := os.Open(filepath.Join(work, name))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", name, err)
	}
	defer f.Close()
	stat, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat %s: %w", name, err)
	}
	if stat.Size() > maxResultsSize {
		return nil, fmt.Errorf("%s is larger than %d bytes", name, maxResultsSize)
	}
	var (
		found []finding.Finding
		errs  []error
	)
	dec := json.NewDecoder(f)
	for line := 1; ; line++ {
		var r result
		err := dec.Decode(&r)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s ends early: %w", name, err))
			break
		}
		if !keep(r) {
			continue
		}
		fd, err := r.finding()
		if err != nil {
			errs = append(errs, fmt.Errorf("%s, result %d: %w", name, line, err))
			continue
		}
		found = append(found, fd)
	}
	return found, errors.Join(errs...)
}

// sessionKey reports whether r, in a job with the session h, is a key
// template's result that may be the owner's own session, which a page that
// echoes it hands the template and a bearer token or a cookie's value can
// look like: one whose key holds a value or piece of the session, in a form
// redact replaces, or lies inside one of its values, or one that names no
// key, since then nothing shows what it matched. Another template's result
// stands, whatever it names, and the runner takes the session out of its
// text. A key template is known by either of the two paths nuclei writes, so
// a release that stops writing one still has its keys checked.
func (r result) sessionKey(h job.Headers, redact *strings.Replacer) bool {
	keyTemplate := strings.HasPrefix(r.Template, keyTemplates+"/") ||
		strings.HasPrefix(r.TemplatePath, templatesDir+"/"+keyTemplates+"/")
	if len(h) == 0 || !keyTemplate {
		return false
	}
	if len(r.Extracted) == 0 {
		return true
	}
	for _, key := range r.Extracted {
		if redact.Replace(key) != key {
			return true
		}
		core := strings.Trim(key, keyEdges)
		for _, hd := range h {
			if len(core) >= minKey && strings.Contains(hd.Value, core) {
				return true
			}
		}
	}
	return false
}

// finding returns r as a finding on the host of the URL it matched at.
func (r result) finding() (finding.Finding, error) {
	if r.TemplateID == "" {
		return finding.Finding{}, errors.New("the result names no template")
	}
	severity, ok := severities[r.Info.Severity]
	if !ok {
		return finding.Finding{}, fmt.Errorf("template %s has the unknown severity %q", r.TemplateID, r.Info.Severity)
	}
	u, err := url.Parse(r.MatchedAt)
	if err != nil || u.Hostname() == "" {
		return finding.Finding{}, fmt.Errorf("template %s matched at %q, which is not a URL with a host", r.TemplateID, r.MatchedAt)
	}
	// nuclei names a result by its template and, where the template has
	// several, the matcher that fired, such as one of ten missing headers.
	rule, title := r.TemplateID, r.Info.Name
	if r.MatcherName != "" {
		rule += ":" + r.MatcherName
		title += ": " + r.MatcherName
	}
	return finding.Finding{
		Scanner:     Name,
		RuleID:      rule,
		Host:        finding.NormalizeHost(u.Hostname()),
		Title:       title,
		Severity:    severity,
		CWE:         firstCWE(r.Info.Classification.CWEID),
		Description: strings.TrimSpace(r.Info.Description),
		Solution:    strings.TrimSpace(r.Info.Remediation),
		References:  r.Info.Reference,
		Locations:   []finding.Location{{URL: r.MatchedAt}},
	}, nil
}

// firstCWE returns the number of the first of ids that reads cwe-<number>,
// or 0 for none. Templates also name NVD's placeholders, such as
// nvd-cwe-other, which are no CWE.
func firstCWE(ids []string) int {
	for _, id := range ids {
		num, ok := strings.CutPrefix(strings.ToLower(id), "cwe-")
		if n, err := strconv.Atoi(num); ok && err == nil && n > 0 {
			return n
		}
	}
	return 0
}

// Version returns nuclei's version and katana's, as "<nuclei's> with katana
// <katana's>", from what each prints for -version.
func (Adapter) Version(ctx context.Context) (string, error) {
	scanner, err := toolVersion(ctx, tool, versionLine)
	if err != nil {
		return "", err
	}
	crawl, err := toolVersion(ctx, crawler, crawlerVersionLine)
	if err != nil {
		return "", err
	}
	return scanner + " with " + crawler + " " + crawl, nil
}

// toolVersion returns the version name prints for -version, from the first
// match of line in what it prints.
func toolVersion(ctx context.Context, name string, line *regexp.Regexp) (string, error) {
	cmd := exec.CommandContext(ctx, name, "-version")
	cmd.WaitDelay = versionWait
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("run %s -version: %w", name, err)
	}
	m := line.FindSubmatch(out)
	if m == nil {
		return "", errors.New(name + " -version printed no version")
	}
	return string(m[1]), nil
}

// Check reports whether nuclei and katana run, by asking each for its
// version.
func (a Adapter) Check(ctx context.Context) error {
	_, err := a.Version(ctx)
	return err
}
