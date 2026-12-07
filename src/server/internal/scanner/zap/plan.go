package zap

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"outrider/internal/scanner/job"
)

const (
	// contextName names the plan's one context.
	contextName = "outrider"
	// reportTemplate is the report the plan writes, which Findings reads.
	reportTemplate = "traditional-json"
	// held is the part of the job's time the plan leaves to ZAP: to start
	// before the plan runs, and to write its report and exit after.
	held = 2 * time.Minute
)

// defaultPorts are the ports ZAP leaves out of the URLs it builds.
var defaultPorts = map[string]string{"http": "80", "https": "443"}

// hexEscape is what ZAP's replacer reads as one byte in a replacement: \x
// and two hex digits.
var hexEscape = regexp.MustCompile(`\\x[0-9A-Fa-f]{2}`)

// plan is an Automation Framework plan, as ZAP reads it. ZAP reads a plan as
// YAML, of which JSON is a part, so the plan is written as JSON.
type plan struct {
	Env  environment `json:"env"`
	Jobs []planJob   `json:"jobs"`
}

type environment struct {
	Contexts   []planContext  `json:"contexts"`
	Parameters planParameters `json:"parameters"`
}

type planContext struct {
	Name         string   `json:"name"`
	URLs         []string `json:"urls"`
	IncludePaths []string `json:"includePaths"`
	ExcludePaths []string `json:"excludePaths"`
}

// planParameters are the plan's own. MaxDuration is in seconds.
type planParameters struct {
	FailOnError       bool `json:"failOnError"`
	FailOnWarning     bool `json:"failOnWarning"`
	ContinueOnFailure bool `json:"continueOnFailure"`
	ProgressToStdout  bool `json:"progressToStdout"`
	MaxDuration       int  `json:"maxDuration"`
}

type planJob struct {
	Type       string         `json:"type"`
	AlwaysRun  bool           `json:"alwaysRun,omitempty"`
	Parameters *jobParameters `json:"parameters,omitempty"`
	Rules      []replacerRule `json:"rules,omitempty"`
}

// jobParameters holds the parameters of every job type, each job setting its
// own. Durations are in minutes, and ZAP reads 0 as no limit.
type jobParameters struct {
	URL                   string `json:"url,omitempty"`
	MaxDuration           int    `json:"maxDuration,omitempty"`
	ThreadCount           int    `json:"threadCount,omitempty"`
	PostForm              *bool  `json:"postForm,omitempty"`
	MaxScanDurationInMins int    `json:"maxScanDurationInMins,omitempty"`
	ThreadPerHost         int    `json:"threadPerHost,omitempty"`
	Template              string `json:"template,omitempty"`
	ReportDir             string `json:"reportDir,omitempty"`
	ReportFile            string `json:"reportFile,omitempty"`
	NumberOfBrowsers      int    `json:"numberOfBrowsers,omitempty"`
	BrowserID             string `json:"browserId,omitempty"`
	ScopeCheck            string `json:"scopeCheck,omitempty"`
	// A script job's. ScriptType is its parameter type, which names the
	// script's type.
	Action     string `json:"action,omitempty"`
	ScriptType string `json:"type,omitempty"`
	Engine     string `json:"engine,omitempty"`
	Name       string `json:"name,omitempty"`
	Inline     string `json:"inline,omitempty"`
}

type replacerRule struct {
	Description       string `json:"description"`
	URL               string `json:"url"`
	MatchType         string `json:"matchType"`
	MatchString       string `json:"matchString"`
	MatchRegex        bool   `json:"matchRegex"`
	ReplacementString string `json:"replacementString"`
}

// Plan builds the Automation Framework plan that scans j's URLs and writes
// ZAP's findings into work. Its one context holds the job's URLs, and each of
// their hosts on any port, and excludes every other URL. With a session it
// also excludes every URL on a logout path (job.LogoutPath), which would end
// the session: neither spider requests one, and the Client Spider's strict
// scope check answers its browser's request to one itself. Its jobs, in order:
// a replacer that sets the session's headers on every https request to those
// hosts and takes them off every plain HTTP request, when the job has a
// session, the traditional spider, at Attack the Client Spider, which crawls
// with a browser, once from each start URL, a wait for the passive scan, a
// script that writes how many records the passive scan has left
// (passiveLeftJobs), a script that writes how many answers of each status ZAP
// has got so far (answersJobs), the active scan at Attack, the report, and
// the answers' script again, the last two run even when the plan stops early.
// The first write keeps the crawls' answers for a run the runner stops in its
// active scan, which never reaches the second.
//
// Every job has a time limit, and so has the plan. Together they fit in the
// time to the job's deadline less two minutes, which are left to ZAP to start
// before the plan and to write the report and exit after it. The spider and
// the active scan run as many threads as the job's concurrency.
//
// ZAP prints every value it reads from a plan, so a plan with a session keeps
// ZAP's progress off its output.
func Plan(j job.Job, work string) ([]byte, error) {
	if j.Rate.Concurrency < 1 {
		return nil, fmt.Errorf("the job's concurrency of %d is not positive", j.Rate.Concurrency)
	}
	urls, hosts, err := contextURLs(j.URLs)
	if err != nil {
		return nil, err
	}
	t, err := split(j.Level, time.Until(j.Deadline), len(urls))
	if err != nil {
		return nil, err
	}
	exclude := excludePaths(hosts)
	if len(j.Headers) > 0 {
		exclude = append(exclude, job.LogoutPath.String())
	}
	p := plan{Env: environment{
		Contexts: []planContext{{
			Name:         contextName,
			URLs:         urls,
			IncludePaths: includePaths(hosts),
			ExcludePaths: exclude,
		}},
		Parameters: planParameters{
			FailOnError:      true,
			ProgressToStdout: len(j.Headers) == 0,
			MaxDuration:      t.plan,
		},
	}}
	if len(j.Headers) > 0 {
		p.Jobs = append(p.Jobs, replacer(j.Headers, hosts))
	}
	attack := j.Level == job.Attack
	p.Jobs = append(p.Jobs, planJob{Type: "spider", Parameters: &jobParameters{
		MaxDuration: t.spider,
		ThreadCount: j.Rate.Concurrency,
		// A posted form can send mail or create a record, which only an
		// attack scan may.
		PostForm: &attack,
	}})
	if attack {
		// The Client Spider's browser runs each page's scripts, so it finds
		// the links and requests they make, which the traditional spider
		// never sees. It also fills in and submits every form it finds, and
		// ZAP's client add-on has no option that stops it, so only an attack
		// scan runs it. A job crawls from its url alone, the context's first
		// URL when it names none, so each start URL gets a job of its own, on
		// its share of the Client Spider's time (split). Each crawls the whole
		// context. Strict has ZAP answer each request the browser makes
		// outside the context with a response of its own, and send none of
		// them on, except a script or a stylesheet (a URL that ends in .js or
		// .css), which it sends on to any host. The default scope check sends
		// every one on. One Firefox, the browser the image carries.
		for _, u := range urls {
			p.Jobs = append(p.Jobs, planJob{Type: "spiderClient", Parameters: &jobParameters{
				URL:              u,
				MaxDuration:      t.client,
				BrowserID:        "firefox-headless",
				NumberOfBrowsers: 1,
				ScopeCheck:       "Strict",
			}})
		}
	}
	p.Jobs = append(p.Jobs, planJob{Type: "passiveScan-wait", Parameters: &jobParameters{MaxDuration: t.passive}})
	p.Jobs = append(p.Jobs, passiveLeftJobs(work)...)
	p.Jobs = append(p.Jobs, answersJobs(work, "outrider-answers-crawled", false)...)
	if attack {
		// Every rule of ZAP's default policy runs, the DOM XSS rule 40026
		// among them, which drives the image's Firefox. Firefox never
		// finished starting while its cache directory, $HOME/.cache, sat on
		// the read-only root, so Command points XDG_CACHE_HOME into the work
		// directory.
		p.Jobs = append(p.Jobs, planJob{
			Type: "activeScan",
			Parameters: &jobParameters{
				MaxScanDurationInMins: t.active,
				ThreadPerHost:         j.Rate.Concurrency,
			},
		})
	}
	p.Jobs = append(p.Jobs, planJob{Type: "report", AlwaysRun: true, Parameters: &jobParameters{
		Template:   reportTemplate,
		ReportDir:  work,
		ReportFile: reportFile,
	}})
	p.Jobs = append(p.Jobs, answersJobs(work, "outrider-answers", true)...)
	b, err := json.Marshal(p)
	if err != nil {
		return nil, fmt.Errorf("encode the plan: %w", err)
	}
	return b, nil
}

// passiveLeftJobs returns the jobs that add and run a standalone script, in
// the image's Graal.js, which writes to passiveLeftFile in work how many
// records the passive scan has still to scan, as ZAP's passive scanner counts
// them. The wait before it ends once that count is 0 or at its maxDuration,
// and nothing else in a plan says which: ZAP reports neither, and its plan's
// progress is off in a job with a session. A count above 0 is a wait that ran
// out of time, which Short reads.
func passiveLeftJobs(work string) []planJob {
	script := "var loader = Java.type('org.parosproxy.paros.control.Control').getSingleton().getExtensionLoader()\n" +
		"var left = loader.getExtension('ExtensionPassiveScan2').getRecordsToScan()\n" +
		"Java.type('java.nio.file.Files').writeString(Java.type('java.nio.file.Path').of(" + scriptPath(work, passiveLeftFile) + "), String(left))\n"
	return scriptJobs("outrider-passive-left", script, false)
}

// answersJobs returns the jobs that add and run a standalone script, in the
// image's Graal.js, which writes to answersFile in work ZAP's in-memory
// statistics of each site's answers by status, as a JSON object of each site
// (scheme://host, and a port its scheme does not imply) to an object of its
// counters, each stats.code.<status> with its count, which Observe reads. The
// script is added to ZAP as name, a name of its own for each write, and both
// jobs run even when the plan stops early when always is set.
func answersJobs(work, name string, always bool) []planJob {
	script := "var stats = Java.type('org.parosproxy.paros.control.Control').getSingleton().getExtensionLoader()" +
		".getExtension('ExtensionStats').getInMemoryStats()\n" +
		"var sites = stats.getAllSiteStats('" + statsCodePrefix + "').entrySet().iterator()\n" +
		"var out = {}\n" +
		"while (sites.hasNext()) {\n" +
		"  var site = sites.next()\n" +
		"  var counts = site.getValue().entrySet().iterator()\n" +
		"  var codes = {}\n" +
		"  while (counts.hasNext()) {\n" +
		"    var c = counts.next()\n" +
		"    codes[c.getKey()] = Number(c.getValue())\n" +
		"  }\n" +
		"  out[site.getKey()] = codes\n" +
		"}\n" +
		"Java.type('java.nio.file.Files').writeString(Java.type('java.nio.file.Path').of(" + scriptPath(work, answersFile) + "), JSON.stringify(out))\n"
	return scriptJobs(name, script, always)
}

// scriptJobs returns the jobs that add script, a standalone script in the
// image's Graal.js, to ZAP as name, then run it, each run even when the plan
// stops early when always is set.
func scriptJobs(name, script string, always bool) []planJob {
	return []planJob{
		{Type: "script", AlwaysRun: always, Parameters: &jobParameters{
			Action: "add", ScriptType: "standalone", Engine: scriptEngine, Name: name, Inline: script,
		}},
		{Type: "script", AlwaysRun: always, Parameters: &jobParameters{Action: "run", ScriptType: "standalone", Name: name}},
	}
}

// scriptPath returns the path of file in work as a JSON string, which a
// script reads as the same string.
func scriptPath(work, file string) string {
	path, err := json.Marshal(filepath.Join(work, file))
	if err != nil {
		// encoding/json fails only on a type or value it cannot encode, and
		// every string encodes, whatever its bytes.
		panic("zap: encode a path as JSON: " + err.Error())
	}
	return string(path)
}

// timing is how long each part of a plan may run: the plan in seconds, and
// its jobs in whole minutes. client is each Client Spider job's.
type timing struct {
	plan, spider, client, passive, active int
}

// split shares the time left before the job's deadline, less what is held
// for ZAP itself, among the level's jobs, for a job of starts start URLs. Of
// the whole minutes, Safe gives a quarter to the passive scan and the rest to
// the spider. Attack gives an eighth each to the spider, the Client Spider
// and the passive scan, and the rest to the active scan. The spider crawls
// from every start URL at once, so its eighth is theirs together, and the
// Client Spider's eighth is shared out the same way among its jobs, one per
// start URL, in whole minutes. Each job gets at least a minute, and a
// deadline that leaves too few for that is an error.
func split(level job.Level, left time.Duration, starts int) (timing, error) {
	budget := left - held
	minutes := int(budget / time.Minute)
	var t timing
	switch level {
	case job.Safe:
		t.passive = max(1, minutes/4)
		t.spider = minutes - t.passive
	case job.Attack:
		t.spider = max(1, minutes/8)
		t.client = max(1, minutes/8/starts)
		t.passive = max(1, minutes/8)
		t.active = minutes - t.spider - starts*t.client - t.passive
	default:
		return timing{}, fmt.Errorf("the job's level %v is not one ZAP runs", level)
	}
	if t.spider < 1 || (level == job.Attack && t.active < 1) {
		return timing{}, fmt.Errorf("the job's deadline, %v away, is too close for ZAP's %v plan", left.Round(time.Second), level)
	}
	t.plan = int(budget / time.Second)
	return t, nil
}

// contextURLs returns the job's URLs as the plan's context takes them, and
// their distinct hosts, in lowercase and in the order they first appear. Each
// must pass job.ParseStartURL. ZAP adds each context URL to the
// context as the URL followed by .*, so each gets a path, without which it
// would take in every host its own is a prefix of, and loses a port its
// scheme implies, which ZAP's own URLs never show.
func contextURLs(raw []string) (urls, hosts []string, err error) {
	if len(raw) == 0 {
		return nil, nil, errors.New("the job names no URL")
	}
	urls = make([]string, 0, len(raw))
	seen := make(map[string]bool, len(raw))
	for _, r := range raw {
		u, err := job.ParseStartURL(r)
		if err != nil {
			return nil, nil, err
		}
		host := u.Hostname()
		if u.Port() == defaultPorts[u.Scheme] {
			u.Host = bracketed(host)
		}
		if u.Path == "" {
			u.Path = "/"
		}
		urls = append(urls, u.String())
		host = strings.ToLower(host)
		if !seen[host] {
			seen[host] = true
			hosts = append(hosts, host)
		}
	}
	return urls, hosts, nil
}

// includePaths returns one include path for each host, which matches every
// http and https URL on that host, at any port, and no other URL.
func includePaths(hosts []string) []string {
	paths := make([]string, 0, len(hosts))
	for _, h := range hosts {
		paths = append(paths, urlPattern("https?", h))
	}
	return paths
}

// excludePaths returns the one exclude path, which matches every URL on none
// of hosts. A scan rule that drives a browser, as the DOM XSS rule does, sends
// on whatever the browser asks for that the context does not exclude: a page's
// third-party resources, and ZAP's API callback URL on the host zap, which the
// client add-on's launch hook opens in every browser ZAP starts. It is a
// negative lookahead, which Java's syntax has.
func excludePaths(hosts []string) []string {
	return []string{`(?i)^(?!` + hostURLs("https?", hosts) + `).*$`}
}

// replacer returns the job that sets each of the session's headers on every
// https request to hosts, each header a replacer rule of its own, and takes it
// off every plain HTTP request. ZAP derives requests from the ones it sent
// before, session included, and its rule for HTTPS content also served over
// HTTP sends them again on http, where the first rule does not apply. A
// replacer rule with no replacement removes its header.
func replacer(h job.Headers, hosts []string) planJob {
	https := urlPattern("https", hosts...)
	rules := make([]replacerRule, 0, 2*len(h))
	for i, hd := range h {
		rules = append(rules, replacerRule{
			Description:       "Outrider session header " + strconv.Itoa(i+1),
			URL:               https,
			MatchType:         "req_header",
			MatchString:       hd.Name,
			ReplacementString: literalReplacement(hd.Value),
		})
	}
	for i, hd := range h {
		rules = append(rules, replacerRule{
			Description: "Outrider session header " + strconv.Itoa(i+1) + " off plain HTTP",
			URL:         `(?i)^http://.*$`,
			MatchType:   "req_header",
			MatchString: hd.Name,
		})
	}
	return planJob{Type: "replacer", Rules: rules}
}

// urlPattern returns a regular expression that matches, whatever the case,
// a whole URL whose scheme matches scheme, itself a pattern, on one of hosts
// at any port. ZAP reads it as a Java regular expression, and it means the
// same in Go's syntax.
func urlPattern(scheme string, hosts ...string) string {
	return `(?i)^` + hostURLs(scheme, hosts)
}

// hostURLs is urlPattern without its flag and its first anchor.
func hostURLs(scheme string, hosts []string) string {
	quoted := make([]string, 0, len(hosts))
	for _, h := range hosts {
		quoted = append(quoted, regexp.QuoteMeta(bracketed(h)))
	}
	return scheme + `://(?:` + strings.Join(quoted, "|") + `)(?::[0-9]+)?(?:[/?#].*)?$`
}

// bracketed returns host as a URL writes it, an IPv6 address in brackets.
func bracketed(host string) string {
	if strings.Contains(host, ":") {
		return "[" + host + "]"
	}
	return host
}

// literalReplacement returns v as ZAP's replacer must be given it to send v
// unchanged. The replacer reads \xHH in a replacement as the byte HH, and
// \\xHH as the text \xHH, so each \x before two hex digits gets a backslash.
func literalReplacement(v string) string {
	return hexEscape.ReplaceAllString(v, `\$0`)
}
