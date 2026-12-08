// Package zap is the runner's adapter for ZAP, which runs one Automation
// Framework plan per job: it spiders the job's URLs, at Attack crawls them
// again with a browser, waits for the passive scan of what it found, at
// Attack runs the active scan too, and writes its findings as a report into
// the work directory, then how many answers of each status it got, which
// Observe reads.
//
// Every request goes through egress, which also resolves the hosts' names,
// since the scan network resolves none. ZAP runs with -silent, so it never
// checks for updates or news, and the plan installs no add-on: the image's
// own are all it has. ZAP's home, which holds its session database and the
// replacer rules that carry a session, and its browsers' profiles and caches
// are made in the work directory for each job and go with it.
//
// ZAP writes its report at the end of the plan, even when the plan stops
// early. A run that leaves none, as one the runner stops does, has no
// findings to give, and Findings says so rather than report none.
package zap

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io/fs"
	"net/http"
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
const Name = "zap"

const (
	// tool is ZAP's launcher, on the image's PATH.
	tool = "zap.sh"
	// jvm is the Java that zap.sh runs ZAP on, on the image's PATH.
	jvm = "java"
	// planFile, in the work directory, is the plan Command writes.
	planFile = "plan.yaml"
	// reportFile, in the work directory, is where the plan's report job
	// writes ZAP's findings.
	reportFile = "report.json"
	// homeDir, in the work directory, is ZAP's home for the job.
	homeDir = "home"
	// tmpDir and cacheDir, in the work directory, are the TMPDIR and
	// XDG_CACHE_HOME of ZAP's run. geckodriver makes each Firefox profile
	// under TMPDIR, and Firefox keeps its cache under XDG_CACHE_HOME, which
	// it must be able to write or it never finishes starting. In the image's
	// /tmp both would outlive the job, a job the runner stopped included, and
	// carry the cookies a site set to the next one.
	tmpDir   = "tmp"
	cacheDir = "cache"
	// passiveLeftFile, in the work directory, is where the plan's script
	// writes how many records the passive scan had left once its wait ended.
	passiveLeftFile = "passive-left.txt" //nolint:gosec // G101: a file's name, whose "pass" in passive the rule reads as a password, and no credential
	// answersFile, in the work directory, is where the plan's two answers
	// scripts write ZAP's statistics of each site's answers by status: once
	// the passive scan's wait ends, and again as the plan ends, the second
	// write over the first.
	answersFile = "answers.json"
	// statsCodePrefix starts the name of each of those statistics, which
	// ends in the status.
	statsCodePrefix = "stats.code."
	// scriptEngine is the script engine of the image's Graal.js add-on.
	scriptEngine = "ECMAScript : Graal.js"
	// zapLog, in ZAP's home, is the log ZAP writes whatever the plan's
	// progress setting, and rolls to zapLog.1 up to zapLog.3 at 4 MB each,
	// as the log4j2.properties it writes into its home says.
	zapLog      = "zap.log"
	zapLogRolls = 3
	// maxLogLine bounds one line of ZAP's log, which Short reads.
	maxLogLine = 1 << 20
	// versionWait bounds the wait for a command's output once its context
	// has killed it.
	versionWait = time.Second
	// maxReportSize bounds the report. A larger one is an error, never a
	// truncated read.
	maxReportSize = 64 << 20
	// falsePositive is the confidence ZAP gives an alert someone marked a
	// false positive.
	falsePositive = "0"
)

var (
	// severities maps ZAP's risk codes onto finding's severities.
	severities = map[string]finding.Severity{
		"3": finding.High,
		"2": finding.Medium,
		"1": finding.Low,
		"0": finding.Info,
	}
	// confidences names ZAP's confidence codes, all but the false positive.
	confidences = map[string]string{
		"1": "low",
		"2": "medium",
		"3": "high",
		"4": "confirmed",
	}
	// phases names what ZAP does in each job of the plan.
	phases = map[string]string{
		"spider":           "spidering",
		"spiderClient":     "crawling with a browser",
		"passiveScan-wait": "passive scan",
		"activeScan":       "active scan",
		"report":           "writing the report",
	}
	// jobStarted and urlsFound are the lines of a plan's progress that
	// Progress reads.
	jobStarted = regexp.MustCompile(`^Job (\S+) started$`)
	urlsFound  = regexp.MustCompile(`^Job spider found (\d+) URLs$`)
	// The lines of ZAP's log that Short reads of the active scan, which its
	// core's Scanner and HostProcess write at INFO: the scan's end, a stop of
	// the whole scan, which the plan's job makes 5 s after its
	// maxScanDurationInMins when the scan has not ended by then, and each
	// host's end with the seconds it took. A host whose scan runs past
	// maxScanDurationInMins stops itself, which its time shows, and the rule
	// it was running then logs that it stopped rather than completed.
	scanEnded   = regexp.MustCompile(`scanner with ID \d+ completed in `)
	scanStopped = regexp.MustCompile(`scanner with ID \d+ stopped`)
	hostEnded   = regexp.MustCompile(`completed host \S+ in ([0-9]+(?:[.,][0-9]+)?)s with `)
	ruleStopped = regexp.MustCompile(`stopped host/plugin \S+ \| `)
	// versionLine is the line of zap.sh -version's output that is ZAP's
	// version.
	versionLine = regexp.MustCompile(`(?m)^(\d+\.\d+\.\d+)\s*$`)
	// paragraphEnd and htmlTag take apart the HTML of an alert's texts.
	paragraphEnd = regexp.MustCompile(`(?i)</p\s*>|<br\s*/?>`)
	htmlTag      = regexp.MustCompile(`<[^>]*>`)
)

// Adapter runs ZAP for the runner. It holds no state, so it is safe for
// concurrent use.
type Adapter struct{}

// New returns the ZAP adapter.
func New() Adapter {
	return Adapter{}
}

// Steps returns j's one step: the ZAP run of the plan Command prepares, to
// the job's deadline. It ends short (short) when the plan's passive scan wait
// or its active scan ran out of its time. A spider or the Client Spider that
// does is a crawl its time bounds, and the run is whole.
func (a Adapter) Steps(j job.Job) ([]runner.Step, error) {
	return []runner.Step{{
		Name:  Name,
		Share: 1,
		Command: func(ctx context.Context, work string, _ time.Time) (*exec.Cmd, error) {
			return a.Command(ctx, j, work)
		},
		Progress: a.Progress,
		ExitOK:   a.ExitOK,
		Short:    short,
	}}, nil
}

// Command writes the job's plan, ZAP's home and its browsers' directories
// (tmpDir, cacheDir) into the work directory, and returns the ZAP run of that
// plan. Every request goes through the job's proxy, at most the job's requests
// a second. The active scan takes one host at a time, so its threads per host
// bound what it has in flight, as the spider's threads bound what the spider
// has.
//
// At Attack the Client Spider's proxy serves ZAP's API to its browser, which
// runs the site's own scripts, and the API would hand a script the replacer's
// rules, which carry the session. So every API call takes a key of the job's
// own, 128 random bits on ZAP's command line, which the runner never logs,
// and in ZAP's home, which goes with the job. Neither a key that is off nor
// safe operations without one let a call past it.
func (Adapter) Command(_ context.Context, j job.Job, work string) (*exec.Cmd, error) {
	host, port, err := j.ProxyAddress()
	if err != nil {
		return nil, err
	}
	if j.Rate.RequestsPerSecond < 1 {
		return nil, fmt.Errorf("the job's rate of %d requests a second is not positive", j.Rate.RequestsPerSecond)
	}
	p, err := Plan(j, work)
	if err != nil {
		return nil, err
	}
	home := filepath.Join(work, homeDir)
	if err := os.Mkdir(home, 0o700); err != nil {
		return nil, fmt.Errorf("create ZAP's home: %w", err)
	}
	tmp, cache := filepath.Join(work, tmpDir), filepath.Join(work, cacheDir)
	for _, dir := range []string{tmp, cache} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			return nil, fmt.Errorf("create a directory for ZAP's browsers: %w", err)
		}
	}
	planPath := filepath.Join(work, planFile)
	if err := os.WriteFile(planPath, p, 0o600); err != nil {
		return nil, fmt.Errorf("write the plan: %w", err)
	}
	args := []string{"-cmd", "-silent", "-dir", home, "-autorun", planPath}
	for _, c := range []string{
		"api.disablekey=false",
		"api.nokeyforsafeops=false",
		"api.key=" + rand.Text(),
		"network.connection.httpProxy.enabled=true",
		"network.connection.httpProxy.host=" + host,
		"network.connection.httpProxy.port=" + port,
		// One rule over every host, so the rate holds across them all.
		"network.ratelimit.rules.rule(0).description=Outrider",
		"network.ratelimit.rules.rule(0).enabled=true",
		"network.ratelimit.rules.rule(0).matchStr=.*",
		"network.ratelimit.rules.rule(0).regex=true",
		"network.ratelimit.rules.rule(0).reqsPerSec=" + strconv.Itoa(j.Rate.RequestsPerSecond),
		"network.ratelimit.rules.rule(0).groupBy=RULE",
		"scanner.hostPerScan=1",
		// ZAP answers the requests a browser it drives makes of its own,
		// Firefox's settings and telemetry among them, with a 403. At its
		// default ZAP sends them on, past the context's exclusions.
		"network.localServers.browserRequestAction=BLOCK",
	} {
		args = append(args, "-config", c)
	}
	// The arguments are this adapter's own and the job's proxy and rate,
	// checked above, each an argument of its own with no shell between. The
	// session is in the plan alone.
	cmd := exec.Command(tool, args...) //nolint:gosec,noctx // gosec G204: see above. noctx: the runner owns the process and stops it itself, ctx bounds only this preparation
	cmd.Dir = work
	cmd.Env = append(os.Environ(), "TMPDIR="+tmp, "XDG_CACHE_HOME="+cache)
	return cmd, nil
}

// Progress returns the job of the plan ZAP starts, or how many URLs the
// spider found, as the job's phase. ZAP prints its progress only for a plan
// without a session.
func (Adapter) Progress(line string) string {
	if m := urlsFound.FindStringSubmatch(line); m != nil {
		return "spider found " + m[1] + " URLs"
	}
	if m := jobStarted.FindStringSubmatch(line); m != nil {
		return phases[m[1]]
	}
	return ""
}

// ExitOK reports whether code is one ZAP ends a plan it ran through with: 0,
// or 2 when the plan raised warnings alone, such as a start URL that
// redirects. ZAP exits 1 when the plan raised an error.
func (Adapter) ExitOK(code int) bool {
	return code == 0 || code == 2
}

// report is the part of ZAP's traditional-json report that findings take.
// It holds no request or response, and none are read.
type report struct {
	Sites []site `json:"site"`
}

type site struct {
	Name   string  `json:"@name"`
	Alerts []alert `json:"alerts"`
}

type alert struct {
	PluginID   string     `json:"pluginid"`
	AlertRef   string     `json:"alertRef"`
	Name       string     `json:"name"`
	RiskCode   string     `json:"riskcode"`
	Confidence string     `json:"confidence"`
	Desc       string     `json:"desc"`
	Solution   string     `json:"solution"`
	Reference  string     `json:"reference"`
	CWEID      string     `json:"cweid"`
	Instances  []instance `json:"instances"`
}

type instance struct {
	URI      string `json:"uri"`
	Method   string `json:"method"`
	Param    string `json:"param"`
	Evidence string `json:"evidence"`
}

// Findings reads the findings in ZAP's report in work, one for each alert
// on each site, each of the alert's instances a location. Alerts ZAP holds
// for false positives are no findings. A missing or unreadable report is an
// error, never a run that found nothing. An alert that cannot be read is an
// error, and the others are kept.
func (Adapter) Findings(_ context.Context, _ job.Job, work string) ([]finding.Finding, error) {
	r, err := readReport(filepath.Join(work, reportFile))
	if err != nil {
		return nil, err
	}
	var (
		found []finding.Finding
		errs  []error
	)
	for _, s := range r.Sites {
		u, err := url.Parse(s.Name)
		if err != nil || u.Hostname() == "" {
			errs = append(errs, fmt.Errorf("the report's site %q is not a URL with a host", s.Name))
			continue
		}
		host := finding.NormalizeHost(u.Hostname())
		for i := range s.Alerts {
			a := &s.Alerts[i]
			if a.Confidence == falsePositive {
				continue
			}
			f, err := a.finding(host)
			if err != nil {
				errs = append(errs, err)
				continue
			}
			found = append(found, f)
		}
	}
	return found, errors.Join(errs...)
}

// readReport reads the report at path.
func readReport(path string) (report, error) {
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return report{}, errors.New("ZAP wrote no report, so its plan did not run to its end")
	}
	if err != nil {
		return report{}, fmt.Errorf("open the report: %w", err)
	}
	defer f.Close()
	stat, err := f.Stat()
	if err != nil {
		return report{}, fmt.Errorf("stat the report: %w", err)
	}
	if stat.Size() > maxReportSize {
		return report{}, fmt.Errorf("%s is larger than %d bytes", reportFile, maxReportSize)
	}
	var r report
	if err := json.NewDecoder(f).Decode(&r); err != nil {
		return report{}, fmt.Errorf("read %s: %w", reportFile, err)
	}
	if r.Sites == nil {
		return report{}, fmt.Errorf("%s lists no sites, so it is no traditional-json report", reportFile)
	}
	return r, nil
}

// finding returns a as a finding on host. Its rule is the alert's reference,
// which tells apart the alerts of one scan rule, or the rule's own id where
// the alert has none.
func (a *alert) finding(host string) (finding.Finding, error) {
	rule := cmp.Or(a.AlertRef, a.PluginID)
	if rule == "" {
		return finding.Finding{}, fmt.Errorf("the alert %q names no rule", a.Name)
	}
	severity, ok := severities[a.RiskCode]
	if !ok {
		return finding.Finding{}, fmt.Errorf("alert %s has the unknown risk %q", rule, a.RiskCode)
	}
	confidence, ok := confidences[a.Confidence]
	if !ok {
		return finding.Finding{}, fmt.Errorf("alert %s has the unknown confidence %q", rule, a.Confidence)
	}
	locations := make([]finding.Location, 0, len(a.Instances))
	for _, in := range a.Instances {
		locations = append(locations, finding.Location{URL: in.URI, Method: in.Method, Param: in.Param, Evidence: in.Evidence})
	}
	return finding.Finding{
		Scanner:     Name,
		RuleID:      rule,
		Host:        host,
		Title:       a.Name,
		Severity:    severity,
		Confidence:  confidence,
		CWE:         cwe(a.CWEID),
		Description: strings.Join(paragraphs(a.Desc), "\n\n"),
		Solution:    strings.Join(paragraphs(a.Solution), "\n\n"),
		References:  paragraphs(a.Reference),
		Locations:   locations,
	}, nil
}

// Observe counts the answers ZAP got on the job's hosts, whatever their
// scheme and port, from the statistics the plan's answers scripts last wrote
// in work (answersJobs): ZAP's stats.code.<status> counter of each site. ZAP's
// passive scanner adds to them for each answer it reads from ZAP's history,
// which holds every answer to the spiders, the Client Spider's browser
// included, and few of the active scan's, since a plan run from the command
// line keeps the rest out of it. Blocked counts the walls' statuses: 403, a
// Cloudflare challenge among them, 429, and 503, which Cloudflare's older
// interstitial and rate limits answer with. A 502, a gateway's word that the
// server behind it failed, counts as an answer but no wall. ZAP filters no
// answer, so a site that answers every path with one challenge page shows
// here as every answer
// blocked. A site of another host, such as a third party a page's script
// came from, is left out.
//
// The plan writes the statistics once its crawls and passive scan are done
// and again at its end, so a run the runner stops in its active scan still
// leaves the crawls' answers. A run stopped before the first write, or
// statistics it cannot read, is an error, never a run that got no answers.
func (Adapter) Observe(_ context.Context, j job.Job, work string) (job.Observations, error) {
	_, hosts, err := contextURLs(j.URLs)
	if err != nil {
		return job.Observations{}, err
	}
	ours := make(map[string]bool, len(hosts))
	for _, h := range hosts {
		ours[finding.NormalizeHost(h)] = true
	}
	b, err := os.ReadFile(filepath.Join(work, answersFile))
	if errors.Is(err, fs.ErrNotExist) {
		return job.Observations{}, errors.New("ZAP wrote no statistics, so its plan did not run to its end")
	}
	if err != nil {
		return job.Observations{}, fmt.Errorf("read the statistics: %w", err)
	}
	var sites map[string]map[string]int
	if err := json.Unmarshal(b, &sites); err != nil {
		return job.Observations{}, fmt.Errorf("read %s: %w", answersFile, err)
	}
	var a job.Answers
	for site, counts := range sites {
		u, err := url.Parse(site)
		if err != nil || u.Hostname() == "" {
			return job.Observations{}, fmt.Errorf("the statistics' site %q is not a URL with a host", site)
		}
		if !ours[finding.NormalizeHost(u.Hostname())] {
			continue
		}
		for name, n := range counts {
			code, ok := strings.CutPrefix(name, statsCodePrefix)
			status, err := strconv.Atoi(code)
			if !ok || err != nil {
				return job.Observations{}, fmt.Errorf("the statistic %q of %s is not a count of a status", name, site)
			}
			a.Total += n
			switch status {
			case http.StatusForbidden, http.StatusTooManyRequests, http.StatusServiceUnavailable:
				a.Blocked += n
			}
		}
	}
	return job.Observations{Answers: &a}, nil
}

// cwe returns the CWE id, or 0 for none, which ZAP writes as 0 or -1.
func cwe(id string) int {
	if n, err := strconv.Atoi(id); err == nil && n > 0 {
		return n
	}
	return 0
}

// paragraphs returns the text of each paragraph of s, a text of an alert,
// which ZAP writes as HTML paragraphs. Empty ones are left out.
func paragraphs(s string) []string {
	var out []string
	for _, p := range paragraphEnd.Split(s, -1) {
		if text := strings.TrimSpace(html.UnescapeString(htmlTag.ReplaceAllString(p, ""))); text != "" {
			out = append(out, text)
		}
	}
	return out
}

// Version returns ZAP's version, from what zap.sh -version prints. ZAP needs
// a home of its own to answer, which it fills with about 180 MB, so it gets a
// temporary one that goes once it has answered.
func (Adapter) Version(ctx context.Context) (version string, err error) {
	home, err := os.MkdirTemp("", "zap-version-")
	if err != nil {
		return "", fmt.Errorf("create a home for %s -version: %w", tool, err)
	}
	defer func() {
		if rerr := os.RemoveAll(home); rerr != nil {
			err = errors.Join(err, fmt.Errorf("remove %s -version's home: %w", tool, rerr))
		}
	}()
	cmd := exec.CommandContext(ctx, tool, "-cmd", "-silent", "-version", "-dir", home)
	cmd.WaitDelay = versionWait
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("run %s -version: %w", tool, err)
	}
	m := versionLine.FindSubmatch(out)
	if m == nil {
		return "", errors.New(tool + " -version printed no version")
	}
	return string(m[1]), nil
}

// Check reports whether ZAP can run: that zap.sh is there and the JVM it runs
// ZAP on starts. ZAP itself takes about 15 s and a home of its own to answer
// even -version, too much for a check every 30 s, so the runner asks it once,
// for its version, when it starts.
func (Adapter) Check(ctx context.Context) error {
	if _, err := exec.LookPath(tool); err != nil {
		return fmt.Errorf("find %s: %w", tool, err)
	}
	cmd := exec.CommandContext(ctx, jvm, "-version")
	cmd.WaitDelay = versionWait
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("run %s -version: %w: %s", jvm, err, strings.TrimSpace(string(out)))
	}
	return nil
}
