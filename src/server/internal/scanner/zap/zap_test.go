package zap_test

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"outrider/internal/finding"
	"outrider/internal/scanner/job"
	"outrider/internal/scanner/runner"
	"outrider/internal/scanner/zap"
)

// The session the fixture's run sent, as job.json would carry it.
var fixtureSession = job.Headers{
	{Name: "Cookie", Value: "outrider_session=dummy-s3cr3t-cookie"},
	{Name: "X-Outrider-Probe", Value: "probe-s3cr3t-value"},
}

// command returns the arguments of the ZAP run Command returns for j, and
// the work directory it prepared.
func command(t *testing.T, j job.Job) (args []string, work string) {
	t.Helper()
	work = t.TempDir()
	cmd, err := zap.New().Command(t.Context(), j, work)
	if err != nil {
		t.Fatalf("Command: %v", err)
	}
	if cmd.Args[0] != "zap.sh" || cmd.Dir != work {
		t.Fatalf("command %q in %q, want zap.sh in the work directory %q", cmd.Args[0], cmd.Dir, work)
	}
	return cmd.Args[1:], work
}

// configs returns the key=value pairs of every -config in args.
func configs(args []string) map[string]string {
	pairs := map[string]string{}
	for i := range len(args) - 1 {
		if args[i] == "-config" {
			key, value, _ := strings.Cut(args[i+1], "=")
			pairs[key] = value
		}
	}
	return pairs
}

func TestCommandRunsThePlan(t *testing.T) {
	j := testJob(job.Attack, 40*time.Minute, "https://site.example/")
	args, work := command(t, j)
	home := filepath.Join(work, "home")
	plan := filepath.Join(work, "plan.yaml")
	if want := []string{"-cmd", "-silent", "-dir", home, "-autorun", plan}; !slices.Equal(args[:len(want)], want) {
		t.Errorf("args %q, want them to start %q", args, want)
	}
	if info, err := os.Stat(home); err != nil || !info.IsDir() {
		t.Errorf("ZAP's home %s is not a directory: %v", home, err)
	}
	written, err := os.ReadFile(plan)
	if err != nil {
		t.Fatal(err)
	}
	built, err := zap.Plan(j, work)
	if err != nil {
		t.Fatal(err)
	}
	// The durations come from the time left to the deadline in whole
	// seconds, which the moment between the two calls does not change.
	if string(written) != string(built) {
		t.Errorf("plan.yaml = %s, want the plan Plan builds, %s", written, built)
	}
	// Every request through egress, at most the job's rate, and the active
	// scan on one host at a time, so its threads per host bound what is in
	// flight. ZAP answers the requests a browser it drives makes of its own,
	// Firefox's settings and telemetry among them, with a 403 rather than
	// send them. Its API takes the job's own key for every call
	// (TestCommandKeysZAPsAPIForTheJobAlone).
	got := configs(args)
	delete(got, "api.key")
	want := map[string]string{
		"api.disablekey":                              "false",
		"api.nokeyforsafeops":                         "false",
		"network.connection.httpProxy.enabled":        "true",
		"network.connection.httpProxy.host":           "outrider-egress",
		"network.connection.httpProxy.port":           "3128",
		"network.ratelimit.rules.rule(0).description": "Outrider",
		"network.ratelimit.rules.rule(0).enabled":     "true",
		"network.ratelimit.rules.rule(0).matchStr":    ".*",
		"network.ratelimit.rules.rule(0).regex":       "true",
		"network.ratelimit.rules.rule(0).reqsPerSec":  "20",
		"network.ratelimit.rules.rule(0).groupBy":     "RULE",
		"scanner.hostPerScan":                         "1",
		"network.localServers.browserRequestAction":   "BLOCK",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("configs = %v, want %v", got, want)
	}
	for _, flag := range []string{"-addoninstall", "-addoninstallall", "-addonupdate", "-daemon", "-host", "-port"} {
		if slices.Contains(args, flag) {
			t.Errorf("args %q hold %s", args, flag)
		}
	}
}

// At Attack the Client Spider's proxy serves ZAP's API to the browser, which
// runs the site's own scripts, and the API would hand one the replacer's
// rules, which carry the session. So every call takes a key of the job's own,
// random and never the same twice, and neither a key that is off nor safe
// operations without one let a call past it.
func TestCommandKeysZAPsAPIForTheJobAlone(t *testing.T) {
	j := testJob(job.Attack, 40*time.Minute, "https://site.example/")
	j.Headers = fixtureSession
	first, work := command(t, j)
	second, _ := command(t, j)
	key := configs(first)["api.key"]
	if len(key) < 26 || strings.Trim(key, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") != "" {
		t.Errorf("api.key %q, want at least 26 characters of base32, 128 random bits", key)
	}
	if other := configs(second)["api.key"]; other == key {
		t.Errorf("two jobs share the API key %q", key)
	}
	for name, want := range map[string]string{"api.disablekey": "false", "api.nokeyforsafeops": "false"} {
		if got := configs(first)[name]; got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
	// The key reaches ZAP on its command line alone, never in the plan,
	// which ZAP prints.
	plan, err := os.ReadFile(filepath.Join(work, "plan.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(plan), key) {
		t.Error("the plan carries the API key")
	}
}

// ZAP's browsers keep their profiles and caches in the work directory, which
// the runner removes with the job, even one it stopped: geckodriver makes
// each Firefox profile under TMPDIR, and Firefox caches under
// XDG_CACHE_HOME. In the container's /tmp they would outlive the job, and a
// cookie the site set reach the next one.
func TestZAPCommandKeepsBrowserFilesUnderWork(t *testing.T) {
	j := testJob(job.Attack, 40*time.Minute, "https://site.example/")
	work := t.TempDir()
	cmd, err := zap.New().Command(t.Context(), j, work)
	if err != nil {
		t.Fatalf("Command: %v", err)
	}
	for key, dir := range map[string]string{"TMPDIR": "tmp", "XDG_CACHE_HOME": "cache"} {
		got := ""
		for _, kv := range cmd.Env {
			if v, ok := strings.CutPrefix(kv, key+"="); ok {
				got = v
			}
		}
		if want := filepath.Join(work, dir); got != want {
			t.Errorf("%s = %q, want %q", key, got, want)
		}
		if info, err := os.Stat(got); err != nil || !info.IsDir() {
			t.Errorf("%s %q is not a directory: %v", key, got, err)
		}
	}
}

// A ZAP job is one step, ZAP's run of the plan, to the job's deadline.
func TestStepsAreTheWholeJob(t *testing.T) {
	j := testJob(job.Attack, 40*time.Minute, "https://site.example/")
	steps, err := zap.New().Steps(j)
	if err != nil {
		t.Fatalf("Steps: %v", err)
	}
	if len(steps) != 1 || steps[0].Name != "zap" || steps[0].Share != 1 {
		t.Fatalf("steps = %+v, want one named zap with a share of 1", steps)
	}
	work := t.TempDir()
	got, err := steps[0].Command(t.Context(), work, j.Deadline)
	if err != nil {
		t.Fatalf("the step's Command: %v", err)
	}
	// Command makes ZAP's home in work, so the second call gets it empty.
	if err := os.RemoveAll(work); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(work, 0o700); err != nil {
		t.Fatal(err)
	}
	want, err := zap.New().Command(t.Context(), j, work)
	if err != nil {
		t.Fatalf("Command: %v", err)
	}
	// Each run gets an API key of its own, the one argument that differs.
	unkeyed := func(args []string) []string {
		out := slices.Clone(args)
		for i, arg := range out {
			if strings.HasPrefix(arg, "api.key=") {
				out[i] = "api.key="
			}
		}
		return out
	}
	if got.Path != want.Path || !slices.Equal(unkeyed(got.Args), unkeyed(want.Args)) || got.Dir != want.Dir || !slices.Equal(got.Env, want.Env) {
		t.Fatalf("the step runs %q %q in %q, want Command's %q %q in %q", got.Path, got.Args, got.Dir, want.Path, want.Args, want.Dir)
	}
}

// The session reaches ZAP in the plan alone, in the work directory that the
// runner removes with the job, never on its command line.
func TestCommandKeepsTheSessionOffItsArguments(t *testing.T) {
	j := testJob(job.Attack, 40*time.Minute, "https://site.example/")
	j.Headers = fixtureSession
	args, work := command(t, j)
	plan, err := os.ReadFile(filepath.Join(work, "plan.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range j.Headers {
		if !strings.Contains(string(plan), h.Value) {
			t.Errorf("the plan does not carry the value of %s", h.Name)
		}
		for _, arg := range args {
			if strings.Contains(arg, h.Value) {
				t.Errorf("the argument %q carries the value of %s", arg, h.Name)
			}
		}
	}
}

// job.Job.ProxyAddress's tests hold every proxy it refuses.
func TestCommandRefusesABadProxy(t *testing.T) {
	j := testJob(job.Safe, 20*time.Minute, "https://site.example/")
	j.Proxy = "http://outrider-egress"
	if _, err := zap.New().Command(t.Context(), j, t.TempDir()); err == nil {
		t.Errorf("Command accepted the proxy %q", j.Proxy)
	}
}

func TestCommandRefusesABadJob(t *testing.T) {
	for name, change := range map[string]func(*job.Job){
		"no URL":       func(j *job.Job) { j.URLs = nil },
		"no rate":      func(j *job.Job) { j.Rate.RequestsPerSecond = 0 },
		"past":         func(j *job.Job) { j.Deadline = time.Now().Add(-time.Minute) },
		"no level":     func(j *job.Job) { j.Level = 0 },
		"ftp URL only": func(j *job.Job) { j.URLs = []string{"ftp://site.example/"} },
	} {
		t.Run(name, func(t *testing.T) {
			j := testJob(job.Safe, 20*time.Minute, "https://site.example/")
			change(&j)
			work := t.TempDir()
			if _, err := zap.New().Command(t.Context(), j, work); err == nil {
				t.Fatal("Command accepted the job")
			}
			if _, err := os.Stat(filepath.Join(work, "plan.yaml")); err == nil {
				t.Error("Command wrote a plan for a job it refused")
			}
		})
	}
}

func TestProgressFromLog(t *testing.T) {
	for line, want := range map[string]string{
		// Lines as ZAP 2.17.1 prints its plan's progress.
		"Job spider started":                                "spidering",
		"Job spider found 6 URLs":                           "spider found 6 URLs",
		"Job passiveScan-wait started":                      "passive scan",
		"Job activeScan started":                            "active scan",
		"Job report started":                                "writing the report",
		"Job replacer started":                              "",
		"Job spider requesting URL https://testtarget/":     "",
		"Job spider finished, time taken: 00:00:00":         "",
		"Job activeScan finished, time taken: 00:02:31":     "",
		"Job report generated report /job/work/report.json": "",
		"Job spider set threadCount = 4":                    "",
		"Job replacer set replacementString = a=s3cr3t":     "",
		"Automation plan succeeded!":                        "",
		"Found Java version 17.0.21.1":                      "",
		"Job unknownJob started":                            "",
		" Job spider started":                               "",
		"":                                                  "",
	} {
		if got := zap.New().Progress(line); got != want {
			t.Errorf("Progress(%q) = %q, want %q", line, got, want)
		}
	}
}

func TestProgressNamesTheClientSpider(t *testing.T) {
	if got, want := zap.New().Progress("Job spiderClient started"), "crawling with a browser"; got != want {
		t.Errorf("Progress(%q) = %q, want %q", "Job spiderClient started", got, want)
	}
}

func TestExitOK(t *testing.T) {
	// The plan ends 0 without errors or warnings, 2 with warnings alone,
	// such as a start URL that redirects, and 1 with an error. Anything else
	// is ZAP or its JVM failing, 3 among them for a JVM out of memory.
	for code, want := range map[int]bool{0: true, 2: true, 1: false, 3: false, 126: false, 137: false} {
		if got := zap.New().ExitOK(code); got != want {
			t.Errorf("ExitOK(%d) = %v, want %v", code, got, want)
		}
	}
}

// fakeTools puts a zap.sh and a java that run the given scripts on PATH.
func fakeTools(t *testing.T, zapScript, javaScript string) {
	t.Helper()
	dir := t.TempDir()
	for name, script := range map[string]string{"zap.sh": zapScript, "java": javaScript} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+script), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir)
	t.Setenv("TMPDIR", t.TempDir())
}

// What zap.sh 2.17.1 prints for -cmd -silent -version: its own lines, the
// home it makes, the JVM's complaint about a read-only home, then the
// version. The fake checks its arguments, and that its home exists.
const zapVersion = `[ "$1 $2 $3 $4" = "-cmd -silent -version -dir" ] && [ -d "$5" ] && [ "$#" = 5 ] || exit 9
echo 'Found Java version 17.0.21.1'
echo 'Read custom JVM args from /home/zap/.ZAP/.ZAP_JVM.properties'
echo 'Using JVM args: -XX:MaxRAMPercentage=50 -XX:+ExitOnOutOfMemoryError'
echo "475 [main] INFO  org.parosproxy.paros.Constant - Copying default configuration to $5/config.xml"
echo 'WARNING: Couldn'"'"'t create user preferences directory. User preferences are unusable.' >&2
echo "$5" > "$TMPDIR/home"
echo '2.17.1'
`

func TestVersionReadsWhatItPrints(t *testing.T) {
	fakeTools(t, zapVersion, "exit 1\n")
	v, err := zap.New().Version(t.Context())
	if err != nil || v != "2.17.1" {
		t.Fatalf("Version = %q, %v, want 2.17.1", v, err)
	}
	home, err := os.ReadFile(filepath.Join(os.Getenv("TMPDIR"), "home"))
	if err != nil {
		t.Fatal(err)
	}
	// The home ZAP made to answer goes once it has.
	if _, err := os.Stat(strings.TrimSpace(string(home))); err == nil {
		t.Errorf("the home %s that -version used is still there", home)
	}
}

func TestVersionFailsWhenZAPDoesNot(t *testing.T) {
	for name, script := range map[string]string{
		"exits with an error": "echo 'Exiting: ZAP requires a minimum of Java 17' \nexit 1\n",
		"prints no version":   "echo hello\n",
	} {
		t.Run(name, func(t *testing.T) {
			fakeTools(t, script, "exit 0\n")
			if _, err := zap.New().Version(t.Context()); err == nil {
				t.Fatal("Version succeeded")
			}
		})
	}
}

// Check runs every 30 s, so it asks the JVM, which answers in a moment,
// rather than ZAP, which takes about 15 s.
func TestCheck(t *testing.T) {
	fakeTools(t, "exit 9\n", `[ "$*" = "-version" ] && echo 'openjdk version "17.0.21"' >&2`+"\n")
	if err := zap.New().Check(t.Context()); err != nil {
		t.Fatalf("Check: %v", err)
	}
	fakeTools(t, "exit 9\n", "exit 1\n")
	if err := zap.New().Check(t.Context()); err == nil {
		t.Fatal("Check passed with a JVM that does not run")
	}
}

// workWith returns a work directory whose report is the named fixture,
// recorded from a ZAP 2.17.1 Attack run of the plan through egress in the
// contract test stack, with fixtureSession as the job's session.
func workWith(t *testing.T, fixture string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", fixture))
	if err != nil {
		t.Fatal(err)
	}
	return workWithReport(t, string(b))
}

func workWithReport(t *testing.T, report string) string {
	t.Helper()
	work := t.TempDir()
	if err := os.WriteFile(filepath.Join(work, "report.json"), []byte(report), 0o600); err != nil {
		t.Fatal(err)
	}
	return work
}

func byRule(found []finding.Finding) map[string]finding.Finding {
	rules := make(map[string]finding.Finding, len(found))
	for i := range found {
		rules[found[i].RuleID] = found[i]
	}
	return rules
}

// The fixture is an Attack job's full run against the test target.
func TestFindingsFromFixture(t *testing.T) {
	j := testJob(job.Attack, 40*time.Minute, "https://testtarget/")
	found, err := zap.New().Findings(t.Context(), j, workWith(t, "testtarget_attack.json"))
	if err != nil {
		t.Fatalf("Findings: %v", err)
	}
	severities := map[string]finding.Severity{}
	for i := range found {
		f := &found[i]
		severities[f.RuleID] = f.Severity
		if f.Scanner != "zap" || f.Host != "testtarget" || f.LocationCount != 0 || len(f.Locations) == 0 {
			t.Errorf("finding %+v is not ZAP's on testtarget with its locations", f)
		}
		for _, l := range f.Locations {
			if !strings.HasPrefix(l.URL, "https://testtarget") || l.Method != http.MethodGet {
				t.Errorf("finding %s has the location %+v, want a GET on https://testtarget", f.RuleID, l)
			}
		}
		for _, text := range append([]string{f.Title, f.Description, f.Solution}, f.References...) {
			if strings.ContainsAny(text, "<>") {
				t.Errorf("finding %s keeps HTML: %q", f.RuleID, text)
			}
		}
	}
	// Each of the target's weaknesses, by ZAP's alert reference: risk 3 is
	// high, 2 medium, 1 low and 0 information.
	want := map[string]finding.Severity{
		"40012":   finding.High,   // the reflected XSS on /search
		"10038-1": finding.Medium, // no Content-Security-Policy
		"40035":   finding.Medium, // /.git/config
		"10020-1": finding.Medium, // no X-Frame-Options
		"10047":   finding.Low,    // HTTPS content also over HTTP
		"10009":   finding.Low,    // nginx in the page
		"10036-2": finding.Low,    // nginx and its version in Server
		"10035-1": finding.Low,    // no Strict-Transport-Security
		"10021":   finding.Low,    // no X-Content-Type-Options
		"10015":   finding.Info,
		"10104":   finding.Info,
	}
	if !reflect.DeepEqual(severities, want) {
		t.Errorf("rules and severities %v, want %v", severities, want)
	}

	rules := byRule(found)
	xss := rules["40012"]
	wantXSS := finding.Location{
		URL:      "https://testtarget/search?q=%3C%2Fp%3E%3CscrIpt%3Ealert%281%29%3B%3C%2FscRipt%3E%3Cp%3E",
		Method:   "GET",
		Param:    "q",
		Evidence: "</p><scrIpt>alert(1);</scRipt><p>",
	}
	if xss.Title != "Cross Site Scripting (Reflected)" || xss.Confidence != "medium" || xss.CWE != 79 ||
		!reflect.DeepEqual(xss.Locations, []finding.Location{wantXSS}) {
		t.Errorf("40012 = %+v, want the reflected XSS on q at medium confidence, CWE 79", xss)
	}
	// HTML paragraphs become paragraphs of text, and the empty ones go.
	if !strings.HasPrefix(xss.Description, "Cross-site Scripting (XSS) is an attack technique") ||
		!strings.Contains(xss.Description, "system compromise.\n\nThere are three types") {
		t.Errorf("40012's description is not its paragraphs as text: %q", xss.Description)
	}
	if !strings.HasPrefix(xss.Solution, "Phase: Architecture and Design\n\nUse a vetted library") {
		t.Errorf("40012's solution is not its paragraphs as text: %q", xss.Solution)
	}

	wantGit := finding.Finding{
		Scanner:     "zap",
		RuleID:      "40035",
		Host:        "testtarget",
		Title:       "Hidden File Found",
		Severity:    finding.Medium,
		Confidence:  "high",
		CWE:         538,
		Description: "A sensitive file was identified as accessible or available. This may leak administrative, configuration, or credential information which can be leveraged by a malicious individual to further attack the system or conduct social engineering efforts.",
		Solution:    "Consider whether or not the component is actually required in production, if it isn't then disable it. If it is then ensure access to it requires appropriate authentication and authorization, or limit exposure to internal systems or specific source IPs, etc.",
		References: []string{
			"https://blog.hboeck.de/archives/892-Introducing-Snallygaster-a-Tool-to-Scan-for-Secrets-on-Web-Servers.html",
			"https://git-scm.com/docs/git-config",
		},
		Locations: []finding.Location{{URL: "https://testtarget/.git/config", Method: "GET", Evidence: "HTTP/1.1 200 OK"}},
	}
	if got := rules["40035"]; !reflect.DeepEqual(got, wantGit) {
		t.Errorf("40035 = %+v, want %+v", got, wantGit)
	}
	// Each instance is a location, missing headers on five pages among them.
	if got := len(rules["10038-1"].Locations); got != 5 {
		t.Errorf("10038-1 has %d locations, want its 5 instances", got)
	}
	// A CWE of 0 is none.
	if got := rules["10104"].CWE; got != 0 {
		t.Errorf("10104 has CWE %d, want none", got)
	}
}

// The fixture's run sent fixtureSession on every request. The report ZAP
// writes holds no request or response, and none of the session's values,
// and neither do the findings read from it.
func TestReportHasNoSessionValue(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "testtarget_attack.json"))
	if err != nil {
		t.Fatal(err)
	}
	report := string(b)
	for _, key := range []string{"requestHeader", "requestBody", "responseHeader", "responseBody"} {
		if strings.Contains(report, key) {
			t.Errorf("the report holds %s, which traditional-json leaves out", key)
		}
	}
	j := testJob(job.Attack, 40*time.Minute, "https://testtarget/")
	j.Headers = fixtureSession
	found, err := zap.New().Findings(t.Context(), j, workWith(t, "testtarget_attack.json"))
	if err != nil || len(found) == 0 {
		t.Fatalf("Findings = %d findings, %v", len(found), err)
	}
	out, err := json.Marshal(found)
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range fixtureSession {
		if strings.Contains(report, h.Value) || strings.Contains(string(out), h.Value) {
			t.Errorf("the value of %s reached the report or the findings", h.Name)
		}
	}
}

// alert is one alert of a traditional-json report, with one instance.
func alert(ref, risk, confidence string) map[string]any {
	return map[string]any{
		"pluginid": strings.Split(ref, "-")[0], "alertRef": ref, "alert": "Alert " + ref, "name": "Alert " + ref,
		"riskcode": risk, "confidence": confidence, "desc": "<p>About " + ref + ".</p>", "solution": "", "reference": "",
		"cweid": "-1", "instances": []map[string]any{{"uri": "https://site.example/" + ref, "method": "GET", "param": "", "evidence": ""}},
	}
}

// report is a traditional-json report of alerts on https://site.example.
func report(t *testing.T, alerts ...map[string]any) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{
		"@programName": "ZAP", "@version": "2.17.1",
		"site": []map[string]any{{"@name": "https://site.example", "@host": "site.example", "@port": "443", "@ssl": "true", "alerts": alerts}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestSeverityAndConfidenceMapping(t *testing.T) {
	alerts := make([]map[string]any, 0, 20)
	for _, risk := range []string{"3", "2", "1", "0"} {
		for _, confidence := range []string{"4", "3", "2", "1", "0"} {
			alerts = append(alerts, alert(risk+confidence+"-1", risk, confidence))
		}
	}
	found, err := zap.New().Findings(t.Context(), testJob(job.Safe, 20*time.Minute, "https://site.example/"), workWithReport(t, report(t, alerts...)))
	if err != nil {
		t.Fatalf("Findings: %v", err)
	}
	severities := map[string]finding.Severity{"3": finding.High, "2": finding.Medium, "1": finding.Low, "0": finding.Info}
	confidences := map[string]string{"4": "confirmed", "3": "high", "2": "medium", "1": "low"}
	want := map[string]finding.Finding{}
	for risk, severity := range severities {
		for confidence, name := range confidences {
			ref := risk + confidence + "-1"
			want[ref] = finding.Finding{Severity: severity, Confidence: name}
		}
	}
	got := map[string]finding.Finding{}
	for _, f := range found {
		got[f.RuleID] = finding.Finding{Severity: f.Severity, Confidence: f.Confidence}
	}
	// Confidence 0 is ZAP's false positive, and no finding.
	if !reflect.DeepEqual(got, want) {
		t.Errorf("findings by rule %v, want %v", got, want)
	}
}

// One bad alert is an error that keeps the others, and an alert without an
// alertRef is named by its plugin.
func TestFindingsKeepWhatTheyCanRead(t *testing.T) {
	noRef := alert("10021", "1", "2")
	noRef["alertRef"] = ""
	r := report(t, alert("10020-1", "2", "2"), alert("90001", "5", "2"), alert("90002", "x", "2"), noRef)
	found, err := zap.New().Findings(t.Context(), testJob(job.Safe, 20*time.Minute, "https://site.example/"), workWithReport(t, r))
	if err == nil {
		t.Error("Findings reported no error for alerts of an unknown risk")
	}
	if got := byRule(found); len(got) != 2 || got["10020-1"].Severity != finding.Medium || got["10021"].Severity != finding.Low {
		t.Errorf("findings %+v, want 10020-1 and 10021", found)
	}
}

// A run that leaves no report, or a broken one, never reads as a clean
// scan: either is an error.
func TestFindingsRefuseAMissingOrBrokenReport(t *testing.T) {
	j := testJob(job.Safe, 20*time.Minute, "https://site.example/")
	if found, err := zap.New().Findings(t.Context(), j, t.TempDir()); err == nil {
		t.Errorf("Findings = %v, nil for a run that wrote no report", found)
	}
	for name, r := range map[string]string{
		"cut short": report(t, alert("10020-1", "2", "2"))[:100],
		"not JSON":  "Automation plan failures:",
		"empty":     "",
		"no sites":  `{"@programName": "ZAP", "@version": "2.17.1"}`,
	} {
		t.Run(name, func(t *testing.T) {
			if found, err := zap.New().Findings(t.Context(), j, workWithReport(t, r)); err == nil {
				t.Errorf("Findings = %v, nil", found)
			}
		})
	}
}

func TestFindingsRefuseAnOversizedReport(t *testing.T) {
	work := t.TempDir()
	f, err := os.Create(filepath.Join(work, "report.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(64<<20 + 1); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := zap.New().Findings(t.Context(), testJob(job.Safe, 20*time.Minute, "https://site.example/"), work); err == nil {
		t.Fatal("Findings read a report over 64 MiB")
	}
}

// shortWork returns a work directory of a ZAP run of j as the step's Command
// prepared it, with passiveLeft as what the plan's script wrote, none when
// nil, and logs as ZAP's log, zap.log first and then its rolls.
func shortWork(t *testing.T, j job.Job, passiveLeft *string, logs ...string) string {
	t.Helper()
	steps, err := zap.New().Steps(j)
	if err != nil {
		t.Fatalf("Steps: %v", err)
	}
	work := t.TempDir()
	if _, err := steps[0].Command(t.Context(), work, j.Deadline); err != nil {
		t.Fatalf("the step's Command: %v", err)
	}
	if passiveLeft != nil {
		if err := os.WriteFile(filepath.Join(work, "passive-left.txt"), []byte(*passiveLeft), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for i, log := range logs {
		name := "zap.log"
		if i > 0 {
			name += "." + strconv.Itoa(i)
		}
		if err := os.WriteFile(filepath.Join(work, "home", name), []byte(log), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return work
}

// ZAP's run ends short when its passive scan wait ran out of its time with
// records left to scan, as the plan's script wrote them, or its active scan,
// at Attack, ended at its maxScanDurationInMins, was stopped, or never ended,
// as ZAP's log shows. A 40-minute Attack job's active scan has 25 minutes.
// The runner then times the job out with every finding partial. A spider or
// the Client Spider that ends at its own limit is a crawl its time bounds,
// and leaves the run whole.
func TestShortReadsWhatZAPReports(t *testing.T) {
	ptr := func(s string) *string { return &s }
	const (
		started = "2026-12-07 10:00:00,000 [ZAP-ActiveScanner] INFO  Scanner - scanner with ID 0 started\n"
		ended   = "2026-12-07 10:20:00,000 [Thread-12] INFO  Scanner - scanner with ID 0 completed in 1200.25s\n"
		stopped = "2026-12-07 10:20:00,000 [ZAP-Automation] INFO  Scanner - scanner with ID 0 stopped\n"
	)
	host := func(seconds string) string {
		return "2026-12-07 10:20:00,000 [ZAP-ActiveScanner-0] INFO  HostProcess - completed host https://site.example in " + seconds + "s with 3 alert(s) raised.\n"
	}
	ruleStopped := "2026-12-07 10:20:00,000 [ZAP-Scanner-0] INFO  HostProcess - stopped host/plugin https://site.example | SqlInjectionScanRule in 6.001s with 29 message(s) sent and 0 alert(s) raised.\n"
	plugin := "2026-12-07 10:10:00,000 [ZAP-ActiveScanner-0] INFO  HostProcess - completed host/plugin https://site.example | SQL Injection in 1600.5s with 12 message(s) sent and 0 alert(s) raised.\n"
	cases := []struct {
		name        string
		level       job.Level
		passiveLeft *string
		logs        []string
		want        string
	}{
		{"safe, the passive scan done", job.Safe, ptr("0"), nil, ""},
		// The count a hand run of the testa image's ZAP wrote, through the
		// plan's own script, when a passive scan script that slept 90 s on
		// each message held the wait to its 1-minute maxDuration.
		{"safe, records left", job.Safe, ptr("14"), nil, "its passive scan ran out of time with 14 records left to scan"},
		{"safe, a line break after the count", job.Safe, ptr("12\n"), nil, "with 12 records left"},
		{"safe, the script never ran", job.Safe, nil, nil, "the plan ended before its passive scan did"},
		{"safe, the count unreadable", job.Safe, ptr("many"), nil, "read what the passive scan left"},
		{"attack, whole", job.Attack, ptr("0"), []string{started + plugin + host("1499.9") + ended}, ""},
		{"attack, a host at its limit", job.Attack, ptr("0"), []string{started + host("1500.004") + ended}, "its active scan reached its 25-minute limit before it ended"},
		{"attack, a comma for the decimal point", job.Attack, ptr("0"), []string{started + host("1503,1") + ended}, "its active scan reached its 25-minute limit"},
		{"attack, stopped", job.Attack, ptr("0"), []string{started + stopped + host("1200") + ended}, "its active scan was stopped before it ended"},
		// The line the recorded cut run logged for the rule it was running at
		// its limit, with the host's time under the limit, as it would read
		// if ZAP changed the host line's shape.
		{"attack, a rule stopped", job.Attack, ptr("0"), []string{started + ruleStopped + host("1200") + ended}, "its active scan stopped a rule before the rule ended"},
		{"attack, never ended", job.Attack, ptr("0"), []string{started}, "its active scan did not run to its end"},
		{"attack, no log", job.Attack, ptr("0"), nil, "its active scan did not run to its end"},
		{"attack, the stop in a rolled log", job.Attack, ptr("0"), []string{ended, started + stopped}, "its active scan was stopped before it ended"},
		{"attack, both cut", job.Attack, ptr("3"), []string{started + host("1600") + ended}, "with 3 records left"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			j := testJob(tc.level, 40*time.Minute, "https://site.example/")
			work := shortWork(t, j, tc.passiveLeft, tc.logs...)
			steps, err := zap.New().Steps(j)
			if err != nil {
				t.Fatalf("Steps: %v", err)
			}
			err = steps[0].Short(work)
			switch {
			case tc.want == "" && err != nil:
				t.Fatalf("Short = %v, want the run whole", err)
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Fatalf("Short = %v, want an error holding %q", err, tc.want)
			}
		})
	}
}

// The lines of ZAP's log Short reads, kept from two runs through the runner,
// on the testa image, against the test target at 5 requests a second. In
// the first, a 7-minute Attack job, whose plan gives the active scan 1
// minute, its host process stopped itself at 60.867 s, in the SQL injection
// rule, and logged that its host completed, then that the scan did, with no
// stop of the whole scan. The runner ended that job timed out, "zap ended
// short: its active scan reached its 1-minute limit before it ended", with
// all 11 of its findings partial. The second is the Attack job of the
// contract test, 40 minutes, whose active scan ran its course in 298 s of
// its 25 minutes, and the job completed. In both the passive scan's wait had
// emptied its queue, and the plan's script wrote 0.
func TestShortReadsRecordedActiveScans(t *testing.T) {
	for _, tc := range []struct {
		fixture string
		after   time.Duration
		want    string
	}{
		{"zap_log_active_scan_cut.log", 7 * time.Minute, "its active scan reached its 1-minute limit before it ended"},
		{"zap_log_active_scan_whole.log", 40 * time.Minute, ""},
	} {
		t.Run(tc.fixture, func(t *testing.T) {
			b, err := os.ReadFile(filepath.Join("testdata", tc.fixture))
			if err != nil {
				t.Fatal(err)
			}
			j := testJob(job.Attack, tc.after, "https://testtarget/")
			zero := "0"
			work := shortWork(t, j, &zero, string(b))
			steps, err := zap.New().Steps(j)
			if err != nil {
				t.Fatalf("Steps: %v", err)
			}
			err = steps[0].Short(work)
			switch {
			case tc.want == "" && err != nil:
				t.Fatalf("Short = %v, want the run whole", err)
			case tc.want != "" && (err == nil || err.Error() != tc.want):
				t.Fatalf("Short = %v, want %q", err, tc.want)
			}
		})
	}
}

// The runner reaches Observe through runner.Observer alone, so a signature
// that drifted from it would go unseen.
var _ runner.Observer = zap.Adapter{}

// workWithAnswers returns a work directory whose answers.json, what the
// plan's statistics script writes, is answers.
func workWithAnswers(t *testing.T, answers string) string {
	t.Helper()
	work := t.TempDir()
	if err := os.WriteFile(filepath.Join(work, "answers.json"), []byte(answers), 0o600); err != nil {
		t.Fatal(err)
	}
	return work
}

func answersFixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func observe(t *testing.T, j job.Job, work string) job.Answers {
	t.Helper()
	seen, err := zap.New().Observe(t.Context(), j, work)
	if err != nil {
		t.Fatalf("Observe: %v", err)
	}
	if seen.Answers == nil || seen.Certificates != nil {
		t.Fatalf("Observe = %+v, want answers alone", seen)
	}
	return *seen.Answers
}

// The fixture is what the plan's statistics script wrote at the end of an
// Attack plan, of the spider, the passive scan's wait, a 3-minute active
// scan, the report and the script, which the pinned ZAP 2.17.1 image ran
// straight at the test target, with no egress and no session. The test
// target logged 1,388 requests, and ZAP counted the 62 answers its passive
// scanner read from ZAP's history, on https and on http: the spider's, and
// the few of the active scan's that ZAP keeps there, since a plan run from
// the command line keeps the rest out of it. 12 were 403s, the test target's
// refusal of /static/, a directory with no index, and none a 429.
func TestObserveCountsZAPAnswers(t *testing.T) {
	got := observe(t, testJob(job.Attack, 40*time.Minute, "https://testtarget/"), workWithAnswers(t, answersFixture(t, "testtarget_attack_answers.json")))
	if want := (job.Answers{Total: 62, Blocked: 12}); got != want {
		t.Errorf("Observe = %+v, want %+v", got, want)
	}
}

// ZAP counts every site it reached, a third-party host a page's script came
// from among them, which a Client Spider's browser asks for. Only the job's
// own hosts count, whatever the scheme and port, and the case and trailing
// dot of either spelling. A 429 or a 503 is blocked as a 403 is, and a 502,
// a gateway's word that the server behind it failed, is no wall.
func TestObserveCountsOnlyTheJobsHosts(t *testing.T) {
	answers := `{
		"https://shop.example": {"stats.code.200": 5, "stats.code.403": 2, "stats.code.429": 1},
		"http://shop.example": {"stats.code.301": 3},
		"https://shop.example:8443": {"stats.code.404": 4, "stats.code.503": 6, "stats.code.502": 7},
		"https://Other.Example.": {"stats.code.200": 2},
		"https://cdn.third-party.example": {"stats.code.403": 40}
	}`
	j := testJob(job.Safe, 20*time.Minute, "https://Shop.Example./", "https://other.example/app")
	if got, want := observe(t, j, workWithAnswers(t, answers)), (job.Answers{Total: 30, Blocked: 9}); got != want {
		t.Errorf("Observe = %+v, want %+v, the job's two hosts alone", got, want)
	}
}

// A site that answers every path, its start URL included, with one
// challenge page leaves feroxbuster no answer kept, since its wildcard filter
// learns the page as the site's answer to a missing path, so feroxbuster
// counts every answer blocked from its statistics instead (the feroxbuster
// adapter's TestObserveOfASiteThatChallengesEveryPath). ZAP filters no
// answer, so its own counts show the block too. The fixture is what the
// statistics script wrote at the end of a Safe plan the pinned ZAP image ran
// at a throwaway site that answered every request with a 403 and the body of
// Cloudflare's managed challenge.
func TestObserveCountsEveryChallengeOfASiteThatChallengesEveryPath(t *testing.T) {
	got := observe(t, testJob(job.Safe, 20*time.Minute, "http://site:8080/"), workWithAnswers(t, answersFixture(t, "site_challenge_every_path_answers.json")))
	if want := (job.Answers{Total: 5, Blocked: 5}); got != want {
		t.Errorf("Observe = %+v, want %+v", got, want)
	}
}

// A plan the runner stopped, or one that ended before its statistics script
// ran, leaves no answers.json, and a broken one says nothing either. Neither
// reads as a run that got no answer: each is an error, and the status then
// carries no answers.
func TestObserveWithoutStatisticsIsAnError(t *testing.T) {
	j := testJob(job.Safe, 20*time.Minute, "https://site.example/")
	if seen, err := zap.New().Observe(t.Context(), j, t.TempDir()); err == nil {
		t.Errorf("Observe = %+v, nil for a run that wrote no statistics", seen)
	}
	for name, answers := range map[string]string{
		"empty":               "",
		"not JSON":            "{\"https://site.example\": {\"stats.code.200\": 3",
		"a count not a whole": `{"https://site.example": {"stats.code.200": "3"}}`,
		"a site with no host": `{"site.example": {"stats.code.200": 3}}`,
		"a key not a status":  `{"https://site.example": {"stats.code.OK": 3}}`,
		"another statistic":   `{"https://site.example": {"stats.responseTime.16": 3}}`,
	} {
		t.Run(name, func(t *testing.T) {
			if seen, err := zap.New().Observe(t.Context(), j, workWithAnswers(t, answers)); err == nil {
				t.Errorf("Observe = %+v, nil", seen)
			}
		})
	}
}
