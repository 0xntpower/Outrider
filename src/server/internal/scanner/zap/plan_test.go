package zap_test

import (
	"encoding/json"
	"maps"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"outrider/internal/scanner/job"
	"outrider/internal/scanner/zap"
)

const proxy = "http://outrider-egress:3128"

// testJob is a job of the given level over urls whose deadline is in after
// from now.
func testJob(level job.Level, after time.Duration, urls ...string) job.Job {
	return job.Job{
		ID:       "7-zap",
		ScanID:   7,
		Scanner:  zap.Name,
		Level:    level,
		URLs:     urls,
		Proxy:    proxy,
		Deadline: time.Now().Add(after),
		Rate:     job.Rate{RequestsPerSecond: 20, Concurrency: 4},
	}
}

// plan is the part of an Automation Framework plan the tests read.
type plan struct {
	Env struct {
		Contexts []struct {
			Name         string   `json:"name"`
			URLs         []string `json:"urls"`
			IncludePaths []string `json:"includePaths"`
			ExcludePaths []string `json:"excludePaths"`
		} `json:"contexts"`
		Parameters struct {
			FailOnError       bool `json:"failOnError"`
			FailOnWarning     bool `json:"failOnWarning"`
			ContinueOnFailure bool `json:"continueOnFailure"`
			ProgressToStdout  bool `json:"progressToStdout"`
			MaxDuration       int  `json:"maxDuration"`
		} `json:"parameters"`
	} `json:"env"`
	Jobs []planJob `json:"jobs"`
}

type planJob struct {
	Type             string          `json:"type"`
	AlwaysRun        bool            `json:"alwaysRun"`
	Parameters       map[string]any  `json:"parameters"`
	PolicyDefinition json.RawMessage `json:"policyDefinition"`
	Rules            []struct {
		Description       string `json:"description"`
		URL               string `json:"url"`
		MatchType         string `json:"matchType"`
		MatchString       string `json:"matchString"`
		MatchRegex        bool   `json:"matchRegex"`
		ReplacementString string `json:"replacementString"`
	} `json:"rules"`
}

// buildPlan returns the plan Plan builds for j, decoded. ZAP reads it as
// YAML, of which JSON is a part, so it is decoded as JSON.
func buildPlan(t *testing.T, j job.Job, work string) plan {
	t.Helper()
	b, err := zap.Plan(j, work)
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	return decodePlan(t, b)
}

// decodePlan returns b, a plan Plan built, decoded.
func decodePlan(t *testing.T, b []byte) plan {
	t.Helper()
	var p plan
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		t.Fatalf("the plan %s is not the JSON the tests read: %v", b, err)
	}
	return p
}

func jobTypes(p plan) []string {
	types := make([]string, 0, len(p.Jobs))
	for _, j := range p.Jobs {
		types = append(types, j.Type)
	}
	return types
}

func jobOf(t *testing.T, p plan, typ string) planJob {
	t.Helper()
	for _, j := range p.Jobs {
		if j.Type == typ {
			return j
		}
	}
	t.Fatalf("the plan has no %s job: %v", typ, jobTypes(p))
	return planJob{}
}

// param returns the job's integer parameter name.
func param(t *testing.T, j planJob, name string) int {
	t.Helper()
	v, ok := j.Parameters[name].(float64)
	if !ok || v != float64(int(v)) {
		t.Fatalf("job %s has %s = %v, want an integer", j.Type, name, j.Parameters[name])
	}
	return int(v)
}

// wantEnv checks what every plan holds: one context over the job's URLs, a
// plan that stops on its first error, the report job just before the
// statistics' two (TestPlanWritesStatisticsLast), run even when the plan
// stops early, writing traditional-json into work, and the spider running as
// many threads as the job's concurrency.
func wantEnv(t *testing.T, p plan, urls []string, work string) {
	t.Helper()
	if len(p.Env.Contexts) != 1 || !slices.Equal(p.Env.Contexts[0].URLs, urls) {
		t.Fatalf("contexts = %+v, want one over %q", p.Env.Contexts, urls)
	}
	params := p.Env.Parameters
	if !params.FailOnError || params.FailOnWarning || params.ContinueOnFailure {
		t.Errorf("parameters = %+v, want the plan to stop on an error and go on past a warning", params)
	}
	if len(p.Jobs) < 3 {
		t.Fatalf("jobs %q, want the report and the statistics' two last", jobTypes(p))
	}
	report := p.Jobs[len(p.Jobs)-3]
	if report.Type != "report" || !report.AlwaysRun {
		t.Fatalf("the job before the statistics' two is %+v, want a report job that always runs", report)
	}
	for name, want := range map[string]string{"template": "traditional-json", "reportDir": work, "reportFile": "report.json"} {
		if got := report.Parameters[name]; got != want {
			t.Errorf("report %s = %v, want %q", name, got, want)
		}
	}
	if got := param(t, jobOf(t, p, "spider"), "threadCount"); got != 4 {
		t.Errorf("spider threadCount = %d, want the job's concurrency, 4", got)
	}
}

func TestPlanSafe(t *testing.T) {
	urls := []string{"https://site.example/", "https://site.example/login"}
	work := "/job/work"
	p := buildPlan(t, testJob(job.Safe, 20*time.Minute, urls...), work)
	wantEnv(t, p, urls, work)
	if got, want := jobTypes(p), []string{"spider", "passiveScan-wait", "script", "script", "script", "script", "report", "script", "script"}; !slices.Equal(got, want) {
		t.Fatalf("jobs = %q, want %q: no replacer without a session, no Client Spider or active scan at Safe", got, want)
	}
	// Without a session nothing on stdout is secret, so ZAP reports each
	// step there, which Progress reads.
	if !p.Env.Parameters.ProgressToStdout {
		t.Error("the plan keeps its progress off stdout without a session")
	}
	// A form posted with whatever the spider fills in can send mail or
	// create records, which only an attack scan may.
	if got := jobOf(t, p, "spider").Parameters["postForm"]; got != false {
		t.Errorf("spider postForm = %v, want false at Safe", got)
	}
	if got := p.Env.Parameters.MaxDuration; got != 18*60-1 {
		t.Errorf("the plan may run %d s, want %d, its 18 minutes less the moment Plan took", got, 18*60-1)
	}
}

func TestPlanAttackAddsActiveScan(t *testing.T) {
	urls := []string{"https://site.example/"}
	work := "/job/work"
	p := buildPlan(t, testJob(job.Attack, 40*time.Minute, urls...), work)
	wantEnv(t, p, urls, work)
	if got, want := jobTypes(p), []string{"spider", "spiderClient", "passiveScan-wait", "script", "script", "script", "script", "activeScan", "report", "script", "script"}; !slices.Equal(got, want) {
		t.Fatalf("jobs = %q, want %q", got, want)
	}
	active := jobOf(t, p, "activeScan")
	if got := param(t, active, "threadPerHost"); got != 4 {
		t.Errorf("activeScan threadPerHost = %d, want the job's concurrency, 4", got)
	}
	if got := jobOf(t, p, "spider").Parameters["postForm"]; got != true {
		t.Errorf("spider postForm = %v, want true at Attack", got)
	}
	if got := p.Env.Parameters.MaxDuration; got != 38*60-1 {
		t.Errorf("the plan may run %d s, want %d", got, 38*60-1)
	}
}

// The active scan runs ZAP's default policy whole, the DOM XSS rule 40026
// among its rules, which drives the image's Firefox.
func TestPlanAttackRunsTheDOMXSSRule(t *testing.T) {
	p := buildPlan(t, testJob(job.Attack, 40*time.Minute, "https://site.example/"), "/job/work")
	if got := jobOf(t, p, "activeScan").PolicyDefinition; got != nil {
		t.Errorf("activeScan has the policy definition %s, want none, so no rule is off", got)
	}
}

// wantClientSpider checks the plan's spiderClient jobs: one from each of
// urls, in their order, each with one headless Firefox, the browser ZAP's
// image carries, for the given minutes, and Strict, so ZAP answers what the
// browser asks for outside the context itself, scripts and stylesheets
// aside, and never sends it on.
func wantClientSpider(t *testing.T, p plan, minutes int, urls ...string) {
	t.Helper()
	got := make([]map[string]any, 0, len(urls))
	for _, j := range p.Jobs {
		if j.Type == "spiderClient" {
			got = append(got, j.Parameters)
		}
	}
	want := make([]map[string]any, 0, len(urls))
	for _, u := range urls {
		want = append(want, map[string]any{
			"url":              u,
			"browserId":        "firefox-headless",
			"numberOfBrowsers": 1.0,
			"scopeCheck":       "Strict",
			"maxDuration":      float64(minutes),
		})
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("spiderClient jobs' parameters = %v, want %v", got, want)
	}
}

// The Client Spider fills in and submits every form it finds, and ZAP's
// client add-on has no option that stops it. Safe never submits a form, so
// a Safe plan crawls with the traditional spider alone.
func TestPlanSafeLeavesTheClientSpiderOut(t *testing.T) {
	j := testJob(job.Safe, 40*time.Minute, "https://site.example/")
	j.Headers = job.Headers{{Name: "Cookie", Value: "session=s3cr3t"}}
	p := buildPlan(t, j, "/job/work")
	if got, want := jobTypes(p), []string{"replacer", "spider", "passiveScan-wait", "script", "script", "script", "script", "report", "script", "script"}; !slices.Equal(got, want) {
		t.Fatalf("jobs = %q, want %q, no Client Spider at Safe", got, want)
	}
}

// At Attack the Client Spider crawls with a browser after the traditional
// spider, so it finds what a page's scripts link to and request, and the
// passive and active scans take in what both found.
func TestPlanAttackRunsTheClientSpider(t *testing.T) {
	j := testJob(job.Attack, 40*time.Minute, "https://site.example/")
	j.Headers = job.Headers{{Name: "Cookie", Value: "session=s3cr3t"}}
	p := buildPlan(t, j, "/job/work")
	if got, want := jobTypes(p), []string{"replacer", "spider", "spiderClient", "passiveScan-wait", "script", "script", "script", "script", "activeScan", "report", "script", "script"}; !slices.Equal(got, want) {
		t.Fatalf("jobs = %q, want %q", got, want)
	}
	wantClientSpider(t, p, 4, "https://site.example/")
}

// A Client Spider job crawls from its url alone, so each start URL gets a
// job of its own, in their order. They share the Client Spider's eighth of
// the time, as the spider's one job shares its eighth among the start URLs
// it crawls at once. Due in 122 minutes, the plan has 119 whole ones once
// ZAP's two are held back and Plan has taken its moment: 14 each for the
// spider and the passive scan, 4 for each of the three Client Spider jobs,
// and the 79 left for the active scan.
func TestPlanRunsTheClientSpiderFromEachStartURL(t *testing.T) {
	p := buildPlan(t, testJob(job.Attack, 122*time.Minute,
		"https://site.example", "https://site.example:443/app/", "https://shop.example:8443/x"), "/job/work")
	want := []string{"spider", "spiderClient", "spiderClient", "spiderClient", "passiveScan-wait", "script", "script", "script", "script", "activeScan", "report", "script", "script"}
	if got := jobTypes(p); !slices.Equal(got, want) {
		t.Fatalf("jobs = %q, want %q", got, want)
	}
	wantClientSpider(t, p, 4, "https://site.example/", "https://site.example/app/", "https://shop.example:8443/x")
	for typ, want := range map[string]int{"spider": 14, "passiveScan-wait": 14} {
		if got := param(t, jobOf(t, p, typ), "maxDuration"); got != want {
			t.Errorf("%s maxDuration = %d, want %d", typ, got, want)
		}
	}
	if got := param(t, jobOf(t, p, "activeScan"), "maxScanDurationInMins"); got != 79 {
		t.Errorf("activeScan maxScanDurationInMins = %d, want 79", got)
	}
}

// A job due in 40 minutes leaves 38 once ZAP's two are held back, 37 whole
// ones once Plan has taken its moment. Safe gives a quarter to the passive
// scan and the rest to the spider. Attack gives an eighth each to the spider,
// the Client Spider and the passive scan, and the rest to the active scan.
func TestPlanSharesTheDeadline(t *testing.T) {
	for level, want := range map[job.Level]map[string]int{
		job.Safe:   {"spider": 28, "passiveScan-wait": 9},
		job.Attack: {"spider": 4, "spiderClient": 4, "passiveScan-wait": 4, "activeScan": 25},
	} {
		p := buildPlan(t, testJob(level, 40*time.Minute, "https://site.example/"), "/job/work")
		got := map[string]int{}
		for _, j := range p.Jobs {
			for _, name := range []string{"maxDuration", "maxScanDurationInMins"} {
				if _, ok := j.Parameters[name]; ok {
					got[j.Type] = param(t, j, name)
				}
			}
		}
		if !maps.Equal(got, want) {
			t.Errorf("%v: the jobs run for %v minutes, want %v", level, got, want)
		}
	}
}

// Every job's limit fits inside the job's deadline, with room for ZAP to
// start and to write its report, however long the deadline and however many
// start URLs share the Client Spider's time. 7 minutes is the shortest
// deadline both levels accept for one start URL. With more, Plan refuses a
// deadline too close for a minute for each Client Spider job.
func TestPlanDurationsFitTheDeadline(t *testing.T) {
	for _, starts := range []int{1, 3, 20} {
		urls := make([]string, 0, starts)
		for i := range starts {
			urls = append(urls, "https://site"+strconv.Itoa(i)+".example/")
		}
		for _, level := range []job.Level{job.Safe, job.Attack} {
			for _, after := range []time.Duration{7 * time.Minute, 20 * time.Minute, 41 * time.Minute, 6 * time.Hour} {
				wantDurationsFit(t, testJob(level, after, urls...), starts > 1)
			}
		}
	}
}

// wantDurationsFit fails t unless the limits of j's plan fit inside j's
// deadline, less ZAP's two minutes. mayRefuse lets Plan refuse a deadline
// too close.
func wantDurationsFit(t *testing.T, j job.Job, mayRefuse bool) {
	t.Helper()
	after := time.Until(j.Deadline).Round(time.Minute)
	b, err := zap.Plan(j, "/job/work")
	if err != nil {
		if !mayRefuse || !strings.Contains(err.Error(), "too close") {
			t.Errorf("%v, %d start URLs, %v: Plan: %v", j.Level, len(j.URLs), after, err)
		}
		return
	}
	p := decodePlan(t, b)
	minutes := 0
	for _, pj := range p.Jobs {
		for _, name := range []string{"maxDuration", "maxScanDurationInMins"} {
			if _, ok := pj.Parameters[name]; ok {
				n := param(t, pj, name)
				if n < 1 {
					t.Errorf("%v, %d start URLs, %v: %s %s = %d, which ZAP reads as no limit", j.Level, len(j.URLs), after, pj.Type, name, n)
				}
				minutes += n
			}
		}
	}
	budget := after - 2*time.Minute
	if time.Duration(minutes)*time.Minute > budget || time.Duration(p.Env.Parameters.MaxDuration)*time.Second > budget {
		t.Errorf("%v, %d start URLs, %v: jobs of %d minutes in a plan of %d s, want both within %v",
			j.Level, len(j.URLs), after, minutes, p.Env.Parameters.MaxDuration, budget)
	}
}

func TestPlanRefusesADeadlineTooClose(t *testing.T) {
	for level, after := range map[job.Level]time.Duration{job.Safe: 3 * time.Minute, job.Attack: 6 * time.Minute} {
		if _, err := zap.Plan(testJob(level, after, "https://site.example/"), "/job/work"); err == nil {
			t.Errorf("Plan accepted a %v job due in %v", level, after)
		}
	}
	// Each start URL's Client Spider job needs a minute of its own: two
	// leave the active scan none of a 7 minute deadline's 4 whole ones.
	if _, err := zap.Plan(testJob(job.Attack, 7*time.Minute, "https://site.example/", "https://shop.example/"), "/job/work"); err == nil {
		t.Error("Plan accepted an Attack job due in 7 minutes with two start URLs")
	}
	if _, err := zap.Plan(testJob(job.Attack, -time.Minute, "https://site.example/"), "/job/work"); err == nil {
		t.Error("Plan accepted a job past its deadline")
	}
}

// job.ParseStartURL's tests hold every start URL it refuses. The bad host
// here shows its error gets through.
func TestPlanRefusesABadJob(t *testing.T) {
	for name, change := range map[string]func(*job.Job){
		"no URL":         func(j *job.Job) { j.URLs = nil },
		"bad start URL":  func(j *job.Job) { j.URLs = []string{"https://site.example/", "https://a_b.example/"} },
		"no level":       func(j *job.Job) { j.Level = 0 },
		"no concurrency": func(j *job.Job) { j.Rate.Concurrency = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			j := testJob(job.Safe, 20*time.Minute, "https://site.example/")
			change(&j)
			if _, err := zap.Plan(j, "/job/work"); err == nil {
				t.Fatal("Plan accepted the job")
			}
		})
	}
}

// ZAP adds each context URL to the context as itself followed by .*, so
// a URL that ends at its host would take in every host it is a prefix of. The
// plan gives each URL a path, and drops a port its scheme implies, which ZAP's
// own URLs never show.
func TestPlanNormalizesTheContextURLs(t *testing.T) {
	p := buildPlan(t, testJob(job.Safe, 20*time.Minute,
		"https://site.example", "https://site.example:443/a?b=1", "http://site.example:80", "https://site.example:8443/x"), "/job/work")
	want := []string{"https://site.example/", "https://site.example/a?b=1", "http://site.example/", "https://site.example:8443/x"}
	if got := p.Env.Contexts[0].URLs; !slices.Equal(got, want) {
		t.Errorf("context URLs = %q, want %q", got, want)
	}
}

// The context's include paths are Java regular expressions that ZAP matches
// against a whole URL. The ones the plan builds are also valid in Go's
// syntax, which the test checks them with.
func TestPlanIncludePathsMatchOnlyTheHosts(t *testing.T) {
	p := buildPlan(t, testJob(job.Safe, 20*time.Minute,
		"https://a.example/", "https://a.example/login", "https://b.example:8443/", "https://[2001:db8::1]/"), "/job/work")
	paths := p.Env.Contexts[0].IncludePaths
	if len(paths) != 3 {
		t.Fatalf("include paths %q, want one for each of the three hosts", paths)
	}
	cases := []struct {
		host    string
		path    string
		match   []string
		nomatch []string
	}{
		{
			host:  "a.example",
			path:  paths[0],
			match: []string{"https://a.example/", "http://a.example/x?y=1", "https://a.example:8443/", "https://a.example", "HTTPS://A.Example/"},
			nomatch: []string{
				"https://a.example.evil/", "https://xa.example/", "https://aXexample/", "https://a.example@evil.example/",
				"https://evil.example/?a.example", "ftp://a.example/", " https://a.example/",
			},
		},
		{
			host:    "b.example",
			path:    paths[1],
			match:   []string{"https://b.example:8443/", "http://b.example/"},
			nomatch: []string{"https://a.example/", "https://b.example.evil:8443/"},
		},
		{
			host:    "2001:db8::1",
			path:    paths[2],
			match:   []string{"https://[2001:db8::1]/", "https://[2001:db8::1]:8443/x"},
			nomatch: []string{"https://[2001:db8::10]/", "https://2001:db8::1/"},
		},
	}
	for _, c := range cases {
		re, err := regexp.Compile(c.path)
		if err != nil {
			t.Fatalf("the include path %q for %s does not compile: %v", c.path, c.host, err)
		}
		for _, u := range c.match {
			if !re.MatchString(u) {
				t.Errorf("the include path %q for %s does not match %q", c.path, c.host, u)
			}
		}
		for _, u := range c.nomatch {
			if re.MatchString(u) {
				t.Errorf("the include path %q for %s matches %q", c.path, c.host, u)
			}
		}
	}
}

// A scan rule that drives a browser, such as the DOM XSS rule, sends on
// whatever the browser asks for unless the context excludes it: a page's
// third-party resources, and ZAP's API callback URL on the host zap, which
// the client add-on's launch hook opens in every browser ZAP starts. So the
// context excludes every URL on none of its hosts. The exclude path is a Java
// negative lookahead, which Go's syntax lacks, so the test compiles the
// pattern inside it.
func TestPlanExcludesEveryURLOffTheHosts(t *testing.T) {
	p := buildPlan(t, testJob(job.Attack, 40*time.Minute, "https://a.example/", "https://b.example:8443/x"), "/job/work")
	paths := p.Env.Contexts[0].ExcludePaths
	const open, end = "(?i)^(?!", ").*$"
	if len(paths) != 1 || !strings.HasPrefix(paths[0], open) || !strings.HasSuffix(paths[0], end) {
		t.Fatalf("exclude paths %q, want one, %s and the pattern of the hosts' URLs and %s", paths, open, end)
	}
	onHosts, err := regexp.Compile("(?i)^" + strings.TrimSuffix(strings.TrimPrefix(paths[0], open), end))
	if err != nil {
		t.Fatalf("the pattern inside the exclude path %q does not compile: %v", paths[0], err)
	}
	for _, u := range []string{"https://a.example/", "http://a.example/x?y=1", "https://b.example:8443/x", "HTTPS://B.EXAMPLE/"} {
		if !onHosts.MatchString(u) {
			t.Errorf("the exclude path %q excludes %q, on the job's hosts", paths[0], u)
		}
	}
	for _, u := range []string{
		"https://zap/", "https://firefox.settings.services.mozilla.com/v1/", "https://static.third-party.invalid/site.css",
		"https://a.example.evil/", "https://evil.example/?a.example", "ftp://a.example/",
	} {
		if onHosts.MatchString(u) {
			t.Errorf("the exclude path %q leaves in %q, on none of the job's hosts", paths[0], u)
		}
	}
}

// A plan with a session excludes every URL on a path job.LogoutPath matches,
// at both levels, so neither spider ever requests one, and the Client
// Spider's strict scope check answers its browser's request to one itself, a
// form's post included. A plan without a session excludes the URLs off its
// hosts alone.
func TestPlanWithASessionExcludesLogoutPaths(t *testing.T) {
	for _, level := range []job.Level{job.Safe, job.Attack} {
		j := testJob(level, 40*time.Minute, "https://a.example/")
		if paths := buildPlan(t, j, "/job/work").Env.Contexts[0].ExcludePaths; len(paths) != 1 {
			t.Errorf("%v without a session, exclude paths %q, want the one off the hosts", level, paths)
		}
		j.Headers = job.Headers{{Name: "Cookie", Value: "session=s3cr3t"}}
		paths := buildPlan(t, j, "/job/work").Env.Contexts[0].ExcludePaths
		if len(paths) != 2 || paths[1] != job.LogoutPath.String() {
			t.Fatalf("%v with a session, exclude paths %q, want the one off the hosts and %q", level, paths, job.LogoutPath)
		}
		// ZAP matches an exclude path against the whole URL.
		re := regexp.MustCompile(paths[1])
		for u, want := range map[string]bool{
			"https://a.example/logout":                  true,
			"https://a.example/Account/LogOff?r=/":      true,
			"https://a.example:443/sign-out.php":        true,
			"https://a.example/index.php?action=logout": true,
			"https://a.example/login":                   false,
			"https://a.example/search?next=/logout":     false,
			"https://logout.example/":                   false,
		} {
			if got := re.MatchString(u); got != want {
				t.Errorf("%v: the exclude path %q matches %q: %v, want %v", level, paths[1], u, got, want)
			}
		}
	}
}

func TestPlanReplacerOnlyForHTTPS(t *testing.T) {
	j := testJob(job.Attack, 40*time.Minute, "https://a.example/", "https://b.example:8443/")
	j.Headers = job.Headers{
		{Name: "Cookie", Value: "session=s3cr3t; theme=dark"},
		{Name: "Authorization", Value: "Bearer t0ken"},
	}
	p := buildPlan(t, j, "/job/work")
	want := []string{"replacer", "spider", "spiderClient", "spiderClient", "passiveScan-wait", "script", "script", "script", "script", "activeScan", "report", "script", "script"}
	if got := jobTypes(p); !slices.Equal(got, want) {
		t.Fatalf("jobs = %q, want %q, the replacer first and a Client Spider job from each start URL", got, want)
	}
	rules := jobOf(t, p, "replacer").Rules
	if len(rules) != 2*len(j.Headers) {
		t.Fatalf("replacer rules %+v, want two for each header", rules)
	}
	descriptions := map[string]bool{}
	for i, r := range rules[:len(j.Headers)] {
		h := j.Headers[i]
		if r.MatchType != "req_header" || r.MatchString != h.Name || r.MatchRegex || r.ReplacementString != h.Value {
			t.Errorf("rule %d = %+v, want the request header %s set to its value", i, r, h.Name)
		}
		descriptions[r.Description] = true
		re, err := regexp.Compile(r.URL)
		if err != nil {
			t.Fatalf("rule %d's URL pattern %q does not compile: %v", i, r.URL, err)
		}
		for _, u := range []string{"https://a.example/", "https://b.example:8443/x?y=1", "HTTPS://A.EXAMPLE/"} {
			if !re.MatchString(u) {
				t.Errorf("rule %d's URL pattern %q does not match %q", i, r.URL, u)
			}
		}
		for _, u := range []string{"http://a.example/", "http://b.example:8443/", "https://c.example/", "https://a.example.evil/"} {
			if re.MatchString(u) {
				t.Errorf("rule %d's URL pattern %q matches %q, where the session must not go", i, r.URL, u)
			}
		}
	}
	// ZAP derives requests from ones it sent before, session included, and
	// one of its active scan rules sends them again over plain HTTP. So each
	// header has a second rule that takes it off every plain HTTP request, to
	// any host.
	for i, r := range rules[len(j.Headers):] {
		h := j.Headers[i]
		if r.MatchType != "req_header" || r.MatchString != h.Name || r.MatchRegex || r.ReplacementString != "" {
			t.Errorf("rule %d = %+v, want the request header %s removed", len(j.Headers)+i, r, h.Name)
		}
		descriptions[r.Description] = true
		re, err := regexp.Compile(r.URL)
		if err != nil {
			t.Fatalf("rule %d's URL pattern %q does not compile: %v", len(j.Headers)+i, r.URL, err)
		}
		for _, u := range []string{"http://a.example/", "http://b.example:8443/x", "http://c.example/", "HTTP://A.EXAMPLE/"} {
			if !re.MatchString(u) {
				t.Errorf("rule %d's URL pattern %q does not match %q", len(j.Headers)+i, r.URL, u)
			}
		}
		for _, u := range []string{"https://a.example/", "https://b.example:8443/x"} {
			if re.MatchString(u) {
				t.Errorf("rule %d's URL pattern %q matches %q, where the session goes", len(j.Headers)+i, r.URL, u)
			}
		}
	}
	if len(descriptions) != len(rules) {
		t.Errorf("rules %+v share a description, which the replacer keys its rules by", rules)
	}
	// ZAP prints every value it reads from a plan as it reads it, the
	// replacer's values included, unless the plan keeps its progress off
	// stdout.
	if p.Env.Parameters.ProgressToStdout {
		t.Error("the plan has ZAP print its progress, which would echo the session")
	}
}

// javaHexDecode does what ZAP's replacer does to a replacement before it
// sends it (HexString.compile in the replacer add-on): \xHH becomes the byte
// HH, and \\xHH becomes \xHH.
func javaHexDecode(s string) string {
	re := regexp.MustCompile(`\\?\\x[0-9A-Fa-f]{2}`)
	return re.ReplaceAllStringFunc(s, func(m string) string {
		if strings.HasPrefix(m, `\\`) {
			return m[1:]
		}
		n, err := strconv.ParseUint(m[2:], 16, 8)
		if err != nil {
			panic(err)
		}
		return string(rune(n))
	})
}

// The replacer reads \xHH in a replacement as a byte, so a value holding one
// would be sent changed. The plan escapes each, and ZAP sends the value whole.
func TestPlanReplacementSurvivesHexDecoding(t *testing.T) {
	for _, value := range []string{
		`plain=1`,
		`a=\x41`,
		`a=\\x41`,
		`a=\\\x41`,
		`\x41\x42`,
		`a=\x4`,
		`a=\xZZ`,
		`ends\`,
		`a=\X41`,
	} {
		j := testJob(job.Safe, 20*time.Minute, "https://site.example/")
		j.Headers = job.Headers{{Name: "Cookie", Value: value}}
		rules := jobOf(t, buildPlan(t, j, "/job/work"), "replacer").Rules
		if got := javaHexDecode(rules[0].ReplacementString); got != value {
			t.Errorf("value %q reaches ZAP as %q, which it sends as %q", value, rules[0].ReplacementString, got)
		}
	}
}

// Right after the passive scan's wait, a standalone script in the image's
// Graal.js asks ZAP's passive scanner how many records it has left, and
// writes the count into work, where the step's Short reads it: ZAP reports
// nowhere else whether the wait ended with its queue empty or at its
// maxDuration, and a plan with a session keeps its progress off ZAP's output.
func TestPlanWritesWhatThePassiveScanLeft(t *testing.T) {
	for _, level := range []job.Level{job.Safe, job.Attack} {
		p := buildPlan(t, testJob(level, time.Hour, "https://site.example/"), "/job/work")
		types := jobTypes(p)
		at := slices.Index(types, "passiveScan-wait")
		if at < 0 || len(types) < at+3 || types[at+1] != "script" || types[at+2] != "script" {
			t.Fatalf("%v: jobs %q, want two script jobs right after the passive scan's wait", level, types)
		}
		add, run := p.Jobs[at+1].Parameters, p.Jobs[at+2].Parameters
		if add["action"] != "add" || add["type"] != "standalone" || add["engine"] != "ECMAScript : Graal.js" ||
			run["action"] != "run" || run["type"] != "standalone" || add["name"] == "" || add["name"] != run["name"] {
			t.Fatalf("%v: script jobs %v and %v, want a standalone Graal.js script added, then run by its name", level, add, run)
		}
		inline, _ := add["inline"].(string)
		for _, part := range []string{
			`getExtension('ExtensionPassiveScan2').getRecordsToScan()`,
			`Path').of("/job/work/passive-left.txt")`,
		} {
			if !strings.Contains(inline, part) {
				t.Errorf("%v: the script %q does not hold %q", level, inline, part)
			}
		}
	}
}

// wantAnswersScript fails t unless add adds a standalone Graal.js script that
// writes ZAP's stats.code.<status> statistics into work as answers.json, and
// run runs it by its name, both run even when the plan stops early as always
// says.
func wantAnswersScript(t *testing.T, level job.Level, add, run planJob, always bool) {
	t.Helper()
	if add.Type != "script" || run.Type != "script" || add.AlwaysRun != always || run.AlwaysRun != always {
		t.Errorf("%v: jobs %+v and %+v, want two script jobs, always run %v", level, add, run, always)
	}
	if add.Parameters["action"] != "add" || add.Parameters["type"] != "standalone" || add.Parameters["engine"] != "ECMAScript : Graal.js" ||
		run.Parameters["action"] != "run" || run.Parameters["type"] != "standalone" || add.Parameters["name"] != run.Parameters["name"] {
		t.Fatalf("%v: script jobs %v and %v, want a standalone Graal.js script added, then run by its name", level, add.Parameters, run.Parameters)
	}
	inline, _ := add.Parameters["inline"].(string)
	for _, part := range []string{
		`getExtension('ExtensionStats').getInMemoryStats()`,
		`getAllSiteStats('stats.code.')`,
		`Path').of("/job/work/answers.json")`,
	} {
		if !strings.Contains(inline, part) {
			t.Errorf("%v: the script %q does not hold %q", level, inline, part)
		}
	}
}

// Last, after the report, a standalone script writes ZAP's count of each
// site's answers by status, its in-memory stats.code.<status> statistics,
// into work, where Observe reads them. Both its jobs always run, as the
// report does, so a plan that stopped early still says what answers it got.
func TestPlanWritesStatisticsLast(t *testing.T) {
	for _, level := range []job.Level{job.Safe, job.Attack} {
		p := buildPlan(t, testJob(level, time.Hour, "https://site.example/"), "/job/work")
		types := jobTypes(p)
		n := len(types)
		if n < 3 || types[n-3] != "report" {
			t.Fatalf("%v: jobs %q, want the report, then two script jobs last", level, types)
		}
		wantAnswersScript(t, level, p.Jobs[n-2], p.Jobs[n-1], true)
	}
}

// The same statistics are written first right after the passive scan's
// script, once the crawls and their passive scan are done, so a run the
// runner stops in its active scan, which never reaches the plan's end, still
// leaves the crawls' answers. The last write replaces the file. Each script
// the plan adds has a name of its own, since all are added to one ZAP.
func TestPlanWritesTheCrawlsStatisticsFirst(t *testing.T) {
	for _, level := range []job.Level{job.Safe, job.Attack} {
		p := buildPlan(t, testJob(level, time.Hour, "https://site.example/"), "/job/work")
		types := jobTypes(p)
		at := slices.Index(types, "passiveScan-wait")
		if at < 0 || len(types) < at+5 {
			t.Fatalf("%v: jobs %q, want four script jobs right after the passive scan's wait", level, types)
		}
		wantAnswersScript(t, level, p.Jobs[at+3], p.Jobs[at+4], false)
		names := map[any]bool{}
		for _, j := range p.Jobs {
			if j.Type == "script" && j.Parameters["action"] == "add" {
				if names[j.Parameters["name"]] {
					t.Errorf("%v: two scripts are named %v", level, j.Parameters["name"])
				}
				names[j.Parameters["name"]] = true
			}
		}
		if len(names) != 3 {
			t.Errorf("%v: the plan adds the scripts %v, want three", level, names)
		}
	}
}
