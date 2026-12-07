// Package zap is the runner's adapter for ZAP, which runs one Automation
// Framework plan per job: it spiders the job's URLs, at Attack crawls them
// again with a browser, waits for the passive scan of what it found, at
// Attack runs the active scan too, and writes its findings as a report into
// the work directory.
//
// Every request goes through egress, which also resolves the hosts' names,
// since the scan network resolves none. ZAP runs with -silent, so it never
// checks for updates or news, and the plan installs no add-on: the image's
// own are all it has. ZAP's home, which holds its session database and the
// replacer rules that carry a session, is made in the work directory for
// each job and goes with it.
//
// ZAP writes its report at the end of the plan, even when the plan stops
// early. A run that leaves none, as one the runner stops does, has no
// findings to give, and Findings says so rather than report none.
package zap

import (
	"bufio"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io/fs"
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
	// passiveLeftFile, in the work directory, is where the plan's script
	// writes how many records the passive scan had left once its wait ended.
	passiveLeftFile = "passive-left.txt" //nolint:gosec // G101: a file's name, whose "pass" in passive the rule reads as a password, and no credential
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
	// maxScanDurationInMins stops itself, and only its time shows it.
	scanEnded   = regexp.MustCompile(`scanner with ID \d+ completed in `)
	scanStopped = regexp.MustCompile(`scanner with ID \d+ stopped`)
	hostEnded   = regexp.MustCompile(`completed host \S+ in ([0-9]+(?:[.,][0-9]+)?)s with `)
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

// short reports why the plan ZAP ran in work covered less than it was to, or
// nil: its passive scan wait ended with records left to scan, as the plan's
// script wrote them, or its active scan, which the plan runs at Attack,
// ended at its maxScanDurationInMins or was stopped before it ended, as ZAP's
// log shows.
func short(work string) error {
	limit, err := activeLimit(work)
	if err != nil {
		return err
	}
	cuts := []error{passiveCut(work)}
	if limit > 0 {
		cuts = append(cuts, activeCut(work, limit))
	}
	return errors.Join(cuts...)
}

// activeLimit returns the maxScanDurationInMins of the active scan of the
// plan in work, or 0 for a plan with none.
func activeLimit(work string) (int, error) {
	b, err := os.ReadFile(filepath.Join(work, planFile))
	if err != nil {
		return 0, fmt.Errorf("read the plan: %w", err)
	}
	var p plan
	if err := json.Unmarshal(b, &p); err != nil {
		return 0, fmt.Errorf("read the plan: %w", err)
	}
	for _, pj := range p.Jobs {
		if pj.Type == "activeScan" && pj.Parameters != nil {
			return pj.Parameters.MaxScanDurationInMins, nil
		}
	}
	return 0, nil
}

// passiveCut reports a passive scan wait that ended with records left to
// scan, as the plan's script wrote them to passiveLeftFile, or a plan that
// ended before the script ran.
func passiveCut(work string) error {
	b, err := os.ReadFile(filepath.Join(work, passiveLeftFile))
	if errors.Is(err, fs.ErrNotExist) {
		return errors.New("the plan ended before its passive scan did")
	}
	if err != nil {
		return fmt.Errorf("read what the passive scan left: %w", err)
	}
	left, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil {
		return fmt.Errorf("read what the passive scan left: %w", err)
	}
	if left > 0 {
		return fmt.Errorf("its passive scan ran out of time with %d records left to scan", left)
	}
	return nil
}

// activeCut reports an active scan, whose limit is limit minutes, that ZAP's
// log in work shows ended at that limit, was stopped, or never ended.
func activeCut(work string, limit int) error {
	var (
		ended, stopped bool
		longest        float64
	)
	for roll := zapLogRolls; roll >= 0; roll-- {
		name := zapLog
		if roll > 0 {
			name += "." + strconv.Itoa(roll)
		}
		err := readLog(filepath.Join(work, homeDir, name), func(line string) {
			ended = ended || scanEnded.MatchString(line)
			stopped = stopped || scanStopped.MatchString(line)
			if m := hostEnded.FindStringSubmatch(line); m != nil {
				if s, err := strconv.ParseFloat(strings.Replace(m[1], ",", ".", 1), 64); err == nil {
					longest = max(longest, s)
				}
			}
		})
		if err != nil {
			return err
		}
	}
	switch {
	case longest >= float64(limit)*time.Minute.Seconds():
		return fmt.Errorf("its active scan reached its %d-minute limit before it ended", limit)
	case stopped:
		return errors.New("its active scan was stopped before it ended")
	case !ended:
		return errors.New("its active scan did not run to its end")
	}
	return nil
}

// readLog calls line with each line of ZAP's log at path. A rolled log that
// is not there was never written.
func readLog(path string, line func(string)) error {
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("open ZAP's log: %w", err)
	}
	defer f.Close()
	lines := bufio.NewScanner(f)
	lines.Buffer(nil, maxLogLine)
	for lines.Scan() {
		line(lines.Text())
	}
	if err := lines.Err(); err != nil {
		return fmt.Errorf("read ZAP's log %s: %w", filepath.Base(path), err)
	}
	return nil
}

// Command writes the job's plan and ZAP's home into the work directory, and
// returns the ZAP run of that plan. Every request goes through the job's
// proxy, at most the job's requests a second. The active scan takes one host
// at a time, so its threads per host bound what it has in flight, as the
// spider's threads bound what the spider has.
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
	planPath := filepath.Join(work, planFile)
	if err := os.WriteFile(planPath, p, 0o600); err != nil {
		return nil, fmt.Errorf("write the plan: %w", err)
	}
	args := []string{"-cmd", "-silent", "-dir", home, "-autorun", planPath}
	for _, c := range []string{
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
