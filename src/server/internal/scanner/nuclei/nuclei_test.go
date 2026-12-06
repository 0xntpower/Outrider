package nuclei_test

import (
	"encoding/json"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"outrider/internal/finding"
	"outrider/internal/scanner/job"
	"outrider/internal/scanner/nuclei"
)

const proxy = "http://outrider-egress:3128"

// The session the fixtures' runs sent, as job.json would carry it. nuclei
// redacts Cookie by itself, and X-Outrider-Probe only through -rd.
var fixtureSession = job.Headers{
	{Name: "Cookie", Value: "outrider_session=dummy-s3cr3t-cookie"},
	{Name: "X-Outrider-Probe", Value: "probe-s3cr3t-value"},
}

func testJob(level job.Level, urls ...string) job.Job {
	return job.Job{
		ID:       "7-nuclei",
		ScanID:   7,
		Scanner:  nuclei.Name,
		Level:    level,
		URLs:     urls,
		Proxy:    proxy,
		Deadline: time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC),
		Rate:     job.Rate{RequestsPerSecond: 20, Concurrency: 4},
	}
}

// valuesOf returns every value that follows flag in args.
func valuesOf(args []string, flag string) []string {
	var values []string
	for i := range len(args) - 1 {
		if args[i] == flag {
			values = append(values, args[i+1])
		}
	}
	return values
}

// command returns the arguments of the nuclei run Command returns for j, and
// the work directory it prepared.
func command(t *testing.T, j job.Job) (args []string, work string) {
	t.Helper()
	work = t.TempDir()
	cmd, err := nuclei.New().Command(t.Context(), j, work)
	if err != nil {
		t.Fatalf("Command: %v", err)
	}
	if cmd.Args[0] != "nuclei" || cmd.Dir != work {
		t.Fatalf("command %q in %q, want nuclei in the work directory %q", cmd.Args[0], cmd.Dir, work)
	}
	return cmd.Args[1:], work
}

// wantArgs fails t unless args hold each flag with exactly the value given,
// once, and each flag in bare.
func wantArgs(t *testing.T, args []string, pairs map[string]string, bare ...string) {
	t.Helper()
	for flag, want := range pairs {
		if got := valuesOf(args, flag); !slices.Equal(got, []string{want}) {
			t.Errorf("args %q give %s %q, want %q alone", args, flag, got, want)
		}
	}
	for _, flag := range bare {
		if !slices.Contains(args, flag) {
			t.Errorf("args %q lack %s", args, flag)
		}
	}
}

// The flags every run carries: targets from the work directory, the baked-in
// HTTP templates alone, every request through egress, the job's rate, JSONL
// results without the raw requests and responses, statistics every 5 s, no
// update check and no colour.
func commonArgs(work string) map[string]string {
	return map[string]string{
		"-l":  filepath.Join(work, "targets.txt"),
		"-t":  "/templates",
		"-pt": "http",
		"-p":  proxy,
		"-rl": "20",
		"-c":  "4",
		// One host and one payload at a time for each template, so no more
		// than -c requests are in flight.
		"-bs": "1",
		"-pc": "1",
		"-o":  filepath.Join(work, "results.jsonl"),
		"-si": "5",
	}
}

var commonFlags = []string{"-pi", "-j", "-or", "-sj", "-duc", "-nc"}

func TestCommandSafeExcludesIntrusiveAndOOB(t *testing.T) {
	args, work := command(t, testJob(job.Safe, "https://site.example/", "http://site.example:8080/login?next=/"))
	pairs := commonArgs(work)
	pairs["-etags"] = "intrusive,dos,fuzz"
	wantArgs(t, args, pairs, append(commonFlags, "-ni")...)
	targets, err := os.ReadFile(filepath.Join(work, "targets.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if want := "https://site.example/\nhttp://site.example:8080/login?next=/\n"; string(targets) != want {
		t.Errorf("targets.txt = %q, want %q", targets, want)
	}
}

func TestCommandAttackEnablesOOB(t *testing.T) {
	args, work := command(t, testJob(job.Attack, "https://site.example/"))
	pairs := commonArgs(work)
	pairs["-etags"] = "dos,fuzz"
	// -pi sends interactsh's own requests through egress too.
	wantArgs(t, args, pairs, commonFlags...)
	if slices.Contains(args, "-ni") {
		t.Errorf("args %q turn the out-of-band checks off", args)
	}
}

// A template that sends a request to a host or port no start URL names, on
// whatever target it runs, is refused by egress every time. It can never
// match, and it would cut every scan's coverage short, so neither level runs
// it.
func TestCommandLeavesOutTemplatesThatReachOutsideTheScope(t *testing.T) {
	for _, level := range []job.Level{job.Safe, job.Attack} {
		args, _ := command(t, testJob(level, "https://site.example/"))
		excluded := valuesOf(args, "-eid")
		if len(excluded) != 1 {
			t.Fatalf("%v args %q give -eid %q, want one list", level, args, excluded)
		}
		ids := strings.Split(excluded[0], ",")
		for _, id := range []string{"CVE-2024-6396", "azure-domain-tenant"} {
			if !slices.Contains(ids, id) {
				t.Errorf("%v run leaves out %q, not %s", level, ids, id)
			}
		}
	}
}

// A scan with a session runs over HTTPS only, so its scope leaves port 80 out
// and refuses plain HTTP. Two templates reach one or the other on whatever
// target they run, and a session job leaves them out too. A job without a
// session runs them, since its scope admits 80.
func TestCommandWithASessionLeavesOutTemplatesThatNeedPlainHTTP(t *testing.T) {
	plain := []string{"exposed-docker-api", "anonymous-distribution-point-sccm"}
	for _, withSession := range []bool{true, false} {
		ids := leftOutIDs(t, withSession)
		for _, id := range plain {
			if left := slices.Contains(ids, id); left != withSession {
				t.Errorf("with a session %v, -eid %q leaves out %s: %v, want %v", withSession, ids, id, left, withSession)
			}
		}
		if !slices.Contains(ids, "CVE-2024-6396") {
			t.Errorf("with a session %v, the run leaves out %q, not the off-scope templates", withSession, ids)
		}
	}
}

// nuclei sends the requests of a template that logs in with digest
// authentication through a client that drops the -H headers, so in a session
// scan they would reach the site without the owner's session. A session job
// leaves those templates out. A job without a session runs them.
func TestCommandWithASessionLeavesOutDigestAuthTemplates(t *testing.T) {
	digest := []string{"CVE-2017-5689", "wildfly-default-login"}
	for _, withSession := range []bool{true, false} {
		ids := leftOutIDs(t, withSession)
		for _, id := range digest {
			if left := slices.Contains(ids, id); left != withSession {
				t.Errorf("with a session %v, -eid %q leaves out %s: %v, want %v", withSession, ids, id, left, withSession)
			}
		}
	}
}

// nuclei's unsafe client writes the -H headers into a raw request after its
// first Host line alone. Two templates send a request with no Host line and
// one pipelines a second request after the first one's body, so in a session
// scan those requests would reach the site without the owner's session. A
// session job leaves the three out. A job without a session runs them. They
// send nothing to a host without a dot, so the contract test's target never
// shows them.
func TestCommandWithASessionLeavesOutTemplatesThatSendRequestsWithoutIt(t *testing.T) {
	sessionless := []string{"directory-listing-no-host-header", "internal-ip-disclosure", "CVE-2022-22536"}
	for _, withSession := range []bool{true, false} {
		ids := leftOutIDs(t, withSession)
		for _, id := range sessionless {
			if left := slices.Contains(ids, id); left != withSession {
				t.Errorf("with a session %v, -eid %q leaves out %s: %v, want %v", withSession, ids, id, left, withSession)
			}
		}
	}
}

// Many sites end the session on a request to their logout path, and a few
// templates request one on whatever target they run, most to check its
// redirect parameter. A session job leaves them out. A job without a session
// runs them.
func TestCommandWithASessionLeavesOutTemplatesThatRequestALogoutPath(t *testing.T) {
	logout := []string{
		"CVE-2020-9043", "CVE-2022-38463", "CVE-2024-21641", "CVE-2024-47308", "CVE-2025-12101",
		"CVE-2025-29927", "CVE-2026-130765", "cisco-implant-detect", "shibboleth-open-redirect",
	}
	for _, withSession := range []bool{true, false} {
		ids := leftOutIDs(t, withSession)
		for _, id := range logout {
			if left := slices.Contains(ids, id); left != withSession {
				t.Errorf("with a session %v, -eid %q leaves out %s: %v, want %v", withSession, ids, id, left, withSession)
			}
		}
	}
}

// leftOutIDs returns the template ids of the -eid list of a Safe job, given
// a session when withSession.
func leftOutIDs(t *testing.T, withSession bool) []string {
	t.Helper()
	j := testJob(job.Safe, "https://site.example/")
	if withSession {
		j.Headers = job.Headers{{Name: "Cookie", Value: "sid=1"}}
	}
	args, _ := command(t, j)
	excluded := valuesOf(args, "-eid")
	if len(excluded) != 1 {
		t.Fatalf("args %q give -eid %q, want one list", args, excluded)
	}
	return strings.Split(excluded[0], ",")
}

func TestCommandPassesHeadersButOmitsRaw(t *testing.T) {
	j := testJob(job.Safe, "https://site.example/")
	j.Headers = job.Headers{
		{Name: "Cookie", Value: "session=s3cr3t; theme=dark"},
		{Name: "X-Api-Token", Value: "t0ken:with:colons"},
	}
	args, _ := command(t, j)
	if got, want := valuesOf(args, "-H"), []string{"Cookie: session=s3cr3t; theme=dark", "X-Api-Token: t0ken:with:colons"}; !slices.Equal(got, want) {
		t.Errorf("-H %q, want %q", got, want)
	}
	// nuclei redacts the named headers in the curl command it adds to each
	// finding, and -or leaves the requests and responses out.
	wantArgs(t, args, map[string]string{"-rd": "Cookie,X-Api-Token"}, "-or")
	for _, dump := range []string{"-irr", "-include-rr", "-sresp", "-store-resp", "-debug", "-dreq", "-dresp", "-tlog", "-elog"} {
		if slices.Contains(args, dump) {
			t.Errorf("args %q hold %s, which writes requests out", args, dump)
		}
	}
}

func TestCommandWithoutSessionSendsNoHeader(t *testing.T) {
	args, _ := command(t, testJob(job.Attack, "https://site.example/"))
	if slices.Contains(args, "-H") || slices.Contains(args, "-rd") {
		t.Errorf("args %q send a session the job does not have", args)
	}
}

// nuclei's -rd stops redacting a value at ', ", & or a line break, and
// sonic escapes <, > and & in each finding nuclei prints, so a session value
// holding any of them would reach the runner's log in part. With
// DISABLE_STDOUT nuclei prints no finding, only its statistics and log lines,
// and its findings go to the results file alone.
func TestCommandKeepsFindingsOffItsOutput(t *testing.T) {
	j := testJob(job.Attack, "https://site.example/")
	j.Headers = job.Headers{{Name: "Cookie", Value: "a='s3cr3t-one'&b=s3cr3t-two"}}
	cmd, err := nuclei.New().Command(t.Context(), j, t.TempDir())
	if err != nil {
		t.Fatalf("Command: %v", err)
	}
	if !slices.Contains(cmd.Env, "DISABLE_STDOUT=true") {
		t.Errorf("env %q lets nuclei print its findings", cmd.Env)
	}
	if got := valuesOf(cmd.Args, "-H"); !slices.Equal(got, []string{"Cookie: a='s3cr3t-one'&b=s3cr3t-two"}) {
		t.Errorf("-H %q, want the value whole", got)
	}
}

// job.Job.ProxyAddress's tests hold every proxy it refuses, a list's comma
// among them.
func TestCommandRefusesABadProxy(t *testing.T) {
	j := testJob(job.Safe, "https://site.example/")
	j.Proxy = "http://a,b:3128"
	if _, err := nuclei.New().Command(t.Context(), j, t.TempDir()); err == nil {
		t.Errorf("Command accepted the proxy %q", j.Proxy)
	}
}

// job.ParseStartURL's tests hold every start URL it refuses. The bad host
// here shows its error gets through.
func TestCommandRefusesABadJob(t *testing.T) {
	for name, change := range map[string]func(*job.Job){
		"no URL":         func(j *job.Job) { j.URLs = nil },
		"bad start URL":  func(j *job.Job) { j.URLs = []string{"https://site.example/", "https://a_b.example/"} },
		"no level":       func(j *job.Job) { j.Level = 0 },
		"no rate":        func(j *job.Job) { j.Rate.RequestsPerSecond = 0 },
		"no concurrency": func(j *job.Job) { j.Rate.Concurrency = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			j := testJob(job.Safe, "https://site.example/")
			change(&j)
			if _, err := nuclei.New().Command(t.Context(), j, t.TempDir()); err == nil {
				t.Fatal("Command accepted the job")
			}
		})
	}
}

func TestProgressFromStats(t *testing.T) {
	for line, want := range map[string]string{
		// A statistics line as nuclei 3.11.1 prints it with -sj.
		`{"duration":"0:03:40","errors":"1368","hosts":"1","matched":"0","percent":"34","requests":"6293","rps":"28","startedAt":"2026-12-03T03:25:28.817279575Z","templates":"10424","total":"18287"}`: "34% of 18287 requests",
		`{"percent":"100","total":"0"}`: "100% of 0 requests",
		// A finding, as nuclei prints it when DISABLE_STDOUT is not set.
		`{"template-id":"git-config","info":{"name":"Git Configuration - Detect","severity":"medium"},"matched-at":"https://testtarget/.git/config"}`: "",
		`{"percent":"x","total":"18287"}`:                "",
		`{"percent":"34"`:                                "",
		"[INF] Templates loaded for current scan: 10424": "",
		"[ERR] Could not read nuclei-ignore file":        "",
		"/_/ /_/\\__,_/\\___/_/\\___/_/   v3.11.1":       "",
		"": "",
	} {
		if got := nuclei.New().Progress(line); got != want {
			t.Errorf("Progress(%q) = %q, want %q", line, got, want)
		}
	}
}

func TestExitOK(t *testing.T) {
	// nuclei exits 0 when its run finished and 1 on any error that stopped it.
	for code, want := range map[int]bool{0: true, 1: false, 2: false, 255: false} {
		if got := nuclei.New().ExitOK(code); got != want {
			t.Errorf("ExitOK(%d) = %v, want %v", code, got, want)
		}
	}
}

// fakeTools puts on PATH, alone, a command of each name in scripts that runs
// its script.
func fakeTools(t *testing.T, scripts map[string]string) {
	t.Helper()
	dir := t.TempDir()
	for name, script := range scripts {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+script), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir)
}

// What nuclei 3.11.1 prints for -version, on stderr and in colour, which -nc
// does not turn off for it.
const nucleiVersion = `if [ "$1" = -version ] && [ "$#" = 1 ]
then
  printf '[\033[34mINF\033[0m] Nuclei Engine Version: v3.11.1\n' >&2
  printf '[\033[34mINF\033[0m] Nuclei Config Directory: /tmp/.config/nuclei\n' >&2
  exit 0
fi
exit 1
`

// What katana 1.9.0 prints for -version: its banner, then the version, on
// stderr and in colour.
const katanaVersion = `if [ "$1" = -version ] && [ "$#" = 1 ]
then
  printf '   __        __\n  / /_____ _/ /____ ____  ___ _\n\n\t\tprojectdiscovery.io\n\n' >&2
  printf '[\033[34mINF\033[0m] Current version: v1.9.0\n' >&2
  exit 0
fi
exit 1
`

func TestVersionReadsWhatItPrints(t *testing.T) {
	fakeTools(t, map[string]string{"nuclei": nucleiVersion, "katana": katanaVersion})
	a := nuclei.New()
	v, err := a.Version(t.Context())
	if err != nil || !strings.HasPrefix(v, "3.11.1 ") {
		t.Fatalf("Version = %q, %v, want nuclei's 3.11.1 first", v, err)
	}
	if err := a.Check(t.Context()); err != nil {
		t.Fatalf("Check: %v", err)
	}
}

func TestCheckFailsWhenTheToolDoesNotRun(t *testing.T) {
	for name, script := range map[string]string{
		"exits with an error": "echo '[FTL] Could not create runner' >&2\nexit 1\n",
		"prints no version":   "echo hello\n",
	} {
		t.Run(name, func(t *testing.T) {
			fakeTools(t, map[string]string{"nuclei": script, "katana": katanaVersion})
			if err := nuclei.New().Check(t.Context()); err == nil {
				t.Fatal("Check passed")
			}
		})
	}
}

// workWith returns a work directory whose results are the named fixture,
// recorded from a nuclei 3.11.1 run of Command's arguments through egress in
// the contract test stack, with fixtureSession as the job's session.
func workWith(t *testing.T, fixture string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", fixture))
	if err != nil {
		t.Fatal(err)
	}
	return workWithResults(t, string(b))
}

func workWithResults(t *testing.T, results string) string {
	t.Helper()
	work := t.TempDir()
	if err := os.WriteFile(filepath.Join(work, "results.jsonl"), []byte(results), 0o600); err != nil {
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

// The fixture is a Safe job's full run against the test target.
func TestFindingsFromFixture(t *testing.T) {
	found, err := nuclei.New().Findings(t.Context(), testJob(job.Safe, "https://testtarget/"), workWith(t, "testtarget_safe.jsonl"))
	if err != nil {
		t.Fatalf("Findings: %v", err)
	}
	counts := map[finding.Severity]int{}
	for i := range found {
		f := &found[i]
		counts[f.Severity]++
		if f.Scanner != "nuclei" || f.Host != "testtarget" || f.LocationCount != 0 || len(f.Locations) != 1 ||
			!strings.HasPrefix(f.Locations[0].URL, "https://testtarget/") {
			t.Errorf("finding %+v is not one location on https://testtarget/", f)
		}
	}
	// git-config, then waf-detect, tech-detect, nginx-version, form-detection
	// and one http-missing-security-headers for each of the ten headers.
	want := map[finding.Severity]int{finding.Medium: 1, finding.Info: 14}
	if !reflect.DeepEqual(counts, want) {
		t.Errorf("severities %v, want %v", counts, want)
	}
	// A result that names its matcher is a rule of its own, so each missing
	// header is a finding of its own, and is titled so.
	rules := byRule(found)
	for _, header := range []string{
		"content-security-policy", "cross-origin-embedder-policy", "cross-origin-opener-policy",
		"cross-origin-resource-policy", "permissions-policy", "referrer-policy", "strict-transport-security",
		"x-content-type-options", "x-frame-options", "x-permitted-cross-domain-policies",
	} {
		rule := "http-missing-security-headers:" + header
		if got, ok := rules[rule]; !ok || got.Title != "HTTP Missing Security Headers: "+header {
			t.Errorf("rule %s = %+v, want one titled for its header", rule, got)
		}
	}
	for rule, title := range map[string]string{
		"tech-detect:nginx":       "Wappalyzer Technology Detection: nginx",
		"waf-detect:nginxgeneric": "WAF Detection: nginxgeneric",
		"nginx-version":           "Nginx version detect",
		"form-detection":          "Form Detection",
	} {
		if got := rules[rule]; got.Title != title {
			t.Errorf("rule %s has the title %q, want %q", rule, got.Title, title)
		}
	}
	if len(rules) != len(found) {
		t.Errorf("%d findings share %d rules, want one rule each", len(found), len(rules))
	}
	got, ok := rules["git-config"]
	if !ok {
		t.Fatal("no finding of rule git-config, the exposed .git/config")
	}
	wantGit := finding.Finding{
		Scanner:     "nuclei",
		RuleID:      "git-config",
		Host:        "testtarget",
		Title:       "Git Configuration - Detect",
		Severity:    finding.Medium,
		CWE:         200,
		Description: "Git configuration was detected via the pattern /.git/config and log file on passed URLs.",
		Locations:   []finding.Location{{URL: "https://testtarget/.git/config"}},
	}
	if !reflect.DeepEqual(got, wantGit) {
		t.Errorf("git-config = %+v, want %+v", got, wantGit)
	}
}

// The fixture's run sent fixtureSession. -or left the requests and responses
// out of nuclei's results and -rd redacted the curl command, and Findings
// takes neither, so no value of the session reaches a finding.
func TestFindingsLeaveOutTheSession(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "testtarget_safe.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	results := string(b)
	for _, key := range []string{`"request":`, `"response":`} {
		if strings.Contains(results, key) {
			t.Errorf("the fixture holds %s, which -or leaves out", key)
		}
	}
	// The run did send the session: its curl commands name the headers, with
	// the values redacted.
	for _, h := range fixtureSession {
		if !strings.Contains(results, "-H '"+h.Name+": ***'") {
			t.Errorf("the fixture's curl commands do not show %s redacted", h.Name)
		}
	}
	found, err := nuclei.New().Findings(t.Context(), testJob(job.Safe, "https://testtarget/"), workWith(t, "testtarget_safe.jsonl"))
	if err != nil {
		t.Fatalf("Findings: %v", err)
	}
	out, err := json.Marshal(found)
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range fixtureSession {
		if strings.Contains(results, h.Value) || strings.Contains(string(out), h.Value) {
			t.Errorf("the value of %s reached the results or the findings", h.Name)
		}
	}
	if strings.Contains(string(out), "curl") {
		t.Errorf("the findings carry the curl command: %s", out)
	}
}

// resultLine is one line of nuclei's JSONL results, built from fields.
func resultLine(t *testing.T, fields map[string]any) string {
	t.Helper()
	b, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	return string(b) + "\n"
}

// match is a result of template id with the given info, at matchedAt.
func match(t *testing.T, id string, info map[string]any, matchedAt string) string {
	t.Helper()
	return resultLine(t, map[string]any{"template-id": id, "info": info, "type": "http", "matched-at": matchedAt})
}

// Even results that carry the session, as a run without -or and -rd writes
// them, give findings without it.
func TestFindingsTakeNothingThatCarriesTheSession(t *testing.T) {
	const secret = "s3cr3t-session-value"
	results := resultLine(t, map[string]any{
		"template-id":  "exposed-thing",
		"info":         map[string]any{"name": "Exposed thing", "severity": "high"},
		"matched-at":   "https://site.example/thing",
		"request":      "GET /thing HTTP/1.1\r\nHost: site.example\r\nCookie: " + secret + "\r\n\r\n",
		"response":     "HTTP/1.1 200 OK\r\n\r\nhello " + secret,
		"curl-command": "curl -X 'GET' -H 'Cookie: " + secret + "' 'https://site.example/thing'",
		"meta":         map[string]any{"cookie": secret},
	})
	found, err := nuclei.New().Findings(t.Context(), testJob(job.Safe, "https://site.example/"), workWithResults(t, results))
	if err != nil || len(found) != 1 {
		t.Fatalf("Findings = %v, %v, want one finding", found, err)
	}
	out, err := json.Marshal(found)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), secret) {
		t.Fatalf("the finding carries the session: %s", out)
	}
}

func TestSeverityMapping(t *testing.T) {
	var results strings.Builder
	for _, sev := range []string{"critical", "high", "medium", "low", "info", "unknown", ""} {
		results.WriteString(match(t, "t-"+sev, map[string]any{"name": sev, "severity": sev}, "https://site.example/"+sev))
	}
	found, err := nuclei.New().Findings(t.Context(), testJob(job.Safe, "https://site.example/"), workWithResults(t, results.String()))
	if err != nil {
		t.Fatalf("Findings: %v", err)
	}
	got := map[string]finding.Severity{}
	for i := range found {
		got[found[i].RuleID] = found[i].Severity
	}
	// A template of unknown severity, or of none, is information.
	want := map[string]finding.Severity{
		"t-critical": finding.Critical, "t-high": finding.High, "t-medium": finding.Medium,
		"t-low": finding.Low, "t-info": finding.Info, "t-unknown": finding.Info, "t-": finding.Info,
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("severities %v, want %v", got, want)
	}
}

func TestCWEParsed(t *testing.T) {
	cases := []struct {
		ids  []string
		want int
	}{
		{[]string{"cwe-79"}, 79},
		// nuclei lowercases the ids, but a template may not have been loaded
		// by it.
		{[]string{"CWE-522", "CWE-540"}, 522},
		// NVD's placeholders name no CWE.
		{[]string{"nvd-cwe-other"}, 0},
		{[]string{"nvd-cwe-noinfo", "cwe-200"}, 200},
		{[]string{"cwe-x", "cwe-0", "cwe-"}, 0},
		{nil, 0},
	}
	var results strings.Builder
	for i, c := range cases {
		info := map[string]any{"name": "n", "severity": "low", "classification": map[string]any{"cwe-id": c.ids}}
		results.WriteString(match(t, "t"+string(rune('a'+i)), info, "https://site.example/"))
	}
	found, err := nuclei.New().Findings(t.Context(), testJob(job.Safe, "https://site.example/"), workWithResults(t, results.String()))
	if err != nil || len(found) != len(cases) {
		t.Fatalf("Findings = %d findings, %v, want %d", len(found), err, len(cases))
	}
	for i, c := range cases {
		if found[i].CWE != c.want {
			t.Errorf("cwe-id %q gave CWE %d, want %d", c.ids, found[i].CWE, c.want)
		}
	}
}

func TestFindingsTakeTheTemplatesText(t *testing.T) {
	info := map[string]any{
		"name":        "Exposed panel",
		"severity":    "low",
		"description": "  A panel is exposed.\n",
		"remediation": "Restrict access to the panel.",
		"reference":   []string{"https://example.com/advisory", "https://example.com/docs"},
	}
	results := resultLine(t, map[string]any{
		"template-id": "exposed-panel", "info": info, "matcher-name": "login-form",
		"matched-at": "https://Site.Example.:8443/admin/login",
	})
	found, err := nuclei.New().Findings(t.Context(), testJob(job.Safe, "https://site.example:8443/"), workWithResults(t, results))
	if err != nil || len(found) != 1 {
		t.Fatalf("Findings = %v, %v, want one finding", found, err)
	}
	want := finding.Finding{
		Scanner:     "nuclei",
		RuleID:      "exposed-panel:login-form",
		Host:        "site.example",
		Title:       "Exposed panel: login-form",
		Severity:    finding.Low,
		Description: "A panel is exposed.",
		Solution:    "Restrict access to the panel.",
		References:  []string{"https://example.com/advisory", "https://example.com/docs"},
		// The matcher that fired names the rule and the title, as nuclei
		// names its results.
		Locations: []finding.Location{{URL: "https://Site.Example.:8443/admin/login"}},
	}
	if !reflect.DeepEqual(found[0], want) {
		t.Fatalf("finding %+v, want %+v", found[0], want)
	}
}

// A run that found nothing, or was stopped before nuclei opened its results,
// leaves no results file.
func TestFindingsWithoutResults(t *testing.T) {
	found, err := nuclei.New().Findings(t.Context(), testJob(job.Safe, "https://site.example/"), t.TempDir())
	if err != nil || len(found) != 0 {
		t.Fatalf("Findings = %v, %v, want none", found, err)
	}
}

// nuclei writes each finding as it finds it, so a run stopped hard may leave
// its last line cut off. What came before the cut still counts.
func TestFindingsKeepsWhatAStoppedRunLeft(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "testtarget_safe.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.SplitAfter(strings.TrimSuffix(string(b), "\n"), "\n")
	last := lines[len(lines)-1]
	cut := strings.Join(lines[:len(lines)-1], "") + last[:len(last)/2]
	found, err := nuclei.New().Findings(t.Context(), testJob(job.Safe, "https://testtarget/"), workWithResults(t, cut))
	if err == nil {
		t.Fatal("Findings reported no error for a cut-off line")
	}
	if len(found) != len(lines)-1 {
		t.Fatalf("%d findings, want the %d before the cut", len(found), len(lines)-1)
	}
}

func TestFindingsRefusesMalformedResults(t *testing.T) {
	ok := map[string]any{"name": "n", "severity": "low"}
	for name, line := range map[string]string{
		"no template":        match(t, "", ok, "https://site.example/"),
		"unknown severity":   match(t, "x", map[string]any{"name": "n", "severity": "severe"}, "https://site.example/"),
		"matched at no URL":  match(t, "x", ok, "site.example:443"),
		"matched at nothing": match(t, "x", ok, ""),
	} {
		t.Run(name, func(t *testing.T) {
			good := match(t, "good", ok, "https://site.example/")
			found, err := nuclei.New().Findings(t.Context(), testJob(job.Safe, "https://site.example/"), workWithResults(t, good+line+good))
			if err == nil {
				t.Fatal("Findings accepted the result")
			}
			if len(found) != 2 {
				t.Fatalf("%d findings, want the 2 good ones around the bad one", len(found))
			}
		})
	}
}

// attackWork returns a work directory holding an Attack job's three results
// files: nuclei's run of the Safe fixture, and the key check's and the
// fuzzing's recorded runs against the test target, each of the named file
// unless keys or dast replaces it.
func attackWork(t *testing.T, keys, dast string) string {
	t.Helper()
	work := workWith(t, "testtarget_safe.jsonl")
	for name, content := range map[string]string{"keys.jsonl": keys, "dast.jsonl": dast} {
		if err := os.WriteFile(filepath.Join(work, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return work
}

// An Attack job's findings come from nuclei's run, the key check and the
// fuzzing: the key the test target plants in its bundle, at the bundle's URL,
// and the search page's reflected parameter, at the URL that showed it.
func TestFindingsReadEveryStepsResults(t *testing.T) {
	keys, dast := fixture(t, "testtarget_attack_keys.jsonl"), fixture(t, "testtarget_attack_dast.jsonl")
	j := testJob(job.Attack, "https://testtarget/")
	j.Headers = fixtureSession
	found, err := nuclei.New().Findings(t.Context(), j, attackWork(t, keys, dast))
	if err != nil {
		t.Fatalf("Findings: %v", err)
	}
	rules := byRule(found)
	if _, ok := rules["git-config"]; !ok {
		t.Error("no finding of nuclei's own run")
	}
	key, ok := rules["stripe-access-token"]
	if !ok || key.Host != "testtarget" || !reflect.DeepEqual(key.Locations, []finding.Location{{URL: "https://testtarget/static/app.js"}}) {
		t.Errorf("stripe-access-token = %+v, want the planted key at https://testtarget/static/app.js", key)
	}
	xss, ok := rules["reflected-xss"]
	if !ok || xss.Host != "testtarget" || len(xss.Locations) != 1 || !strings.HasPrefix(xss.Locations[0].URL, "https://testtarget/search?q=test") {
		t.Errorf("reflected-xss = %+v, want the search page's reflected parameter", xss)
	}
	// The key the check found stays out of the findings. The recorded key
	// is replaced in the fixture by a value that is no key, so the repo
	// holds none.
	planted := fixtureKey(t)
	out, err := json.Marshal(found)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), planted) {
		t.Errorf("the findings carry the key itself: %s", out)
	}
	// A cut-off line in one step's results is an error, and the other
	// results all stand.
	cut, err := nuclei.New().Findings(t.Context(), j, attackWork(t, keys, dast[:len(dast)/2]))
	if err == nil || len(cut) != len(found)-1 {
		t.Errorf("Findings with a cut-off fuzzing result = %d findings, %v, want the other %d and an error", len(cut), err, len(found)-1)
	}
}

// fixtureKey returns the key the recorded key check extracted, without the
// quote its template's pattern ends at.
func fixtureKey(t *testing.T) string {
	t.Helper()
	var r struct {
		Extracted []string `json:"extracted-results"`
	}
	if err := json.Unmarshal([]byte(fixture(t, "testtarget_attack_keys.jsonl")), &r); err != nil || len(r.Extracted) != 1 {
		t.Fatalf("the key check's fixture extracted %q, %v, want one key", r.Extracted, err)
	}
	return strings.Trim(r.Extracted[0], "'")
}

// The session filter runs on the results as nuclei writes them: when the
// recorded key check's key is the session cookie's value, as a page that
// echoes the cookie would make it, the key's result is dropped. It still is
// when the result lacks its template field, from the template's path, so a
// nuclei that stops writing one field does not let the session through.
func TestFindingsDropTheRecordedKeyWhenItIsTheSession(t *testing.T) {
	j := testJob(job.Attack, "https://testtarget/")
	j.Headers = job.Headers{{Name: "Cookie", Value: "outrider_session=" + fixtureKey(t)}}
	keys := fixture(t, "testtarget_attack_keys.jsonl")
	for name, results := range map[string]string{
		"as recorded":        keys,
		"without a template": strings.Replace(keys, `"template":"http/exposures/tokens/stripe/stripe-access-token.yaml",`, "", 1),
	} {
		t.Run(name, func(t *testing.T) {
			if results == keys && name != "as recorded" {
				t.Fatal("the fixture names no template to take out")
			}
			found, err := nuclei.New().Findings(t.Context(), j, attackWork(t, results, ""))
			if err != nil {
				t.Fatalf("Findings: %v", err)
			}
			rules := byRule(found)
			if _, ok := rules["stripe-access-token"]; ok {
				t.Error("the key check reported the session as a leaked key")
			}
			if _, ok := rules["git-config"]; !ok {
				t.Error("the other results went with it")
			}
		})
	}
}

// A page that echoes the session hands it to the key templates, and a session
// such as a bearer token or a cookie can look like a key. In a session job a
// key template's result is the owner's own session, never a leak, when the
// key it names holds one of the session's values or pieces, as it stands or
// escaped as the runner redacts it, or lies inside one, and when it names no
// key, since then nothing shows what it found. Any other key stands, and so
// does another template's result, such as a cookie's missing flag, whatever
// it names: the runner takes the session out of its text.
func TestFindingsNeverReportTheSessionAsAKey(t *testing.T) {
	const (
		jwt    = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJvd25lciJ9.c2lnbmF0dXJlLXZhbHVl"
		sid    = "owner-session-value-0000000001"
		csrf   = "Y3NyZi10b2tlbi12YWx1ZQ=="
		leaked = "a-leaked-key-of-the-site-000001"
	)
	session := job.Headers{
		{Name: "Authorization", Value: "Bearer " + jwt},
		{Name: "Cookie", Value: "theme=dark; sid=" + sid + "; csrf=" + csrf},
	}
	result := func(template string, extracted ...string) string {
		id := strings.TrimSuffix(template[strings.LastIndex(template, "/")+1:], ".yaml")
		fields := map[string]any{
			"template": template, "template-id": id, "matched-at": "https://site.example/" + id,
			"info": map[string]any{"name": id, "severity": "high"},
		}
		if len(extracted) > 0 {
			fields["extracted-results"] = extracted
		}
		return resultLine(t, fields)
	}
	keys := result("http/exposures/tokens/generic/jwt-token.yaml", jwt) +
		// The cookie's value, with the quote the template's pattern ends at.
		result("http/exposures/tokens/stripe/stripe-access-token.yaml", sid+"'") +
		// A piece of the cookie's value alone.
		result("http/exposures/tokens/stripe/stripe-restricted-key.yaml", sid[:24]) +
		// Another cookie's value as a link carries it, escaped.
		result("http/exposures/tokens/generic/general-tokens.yaml", "csrf="+url.QueryEscape(csrf)) +
		// A template that matches without naming what it matched.
		result("http/exposures/tokens/slack/slack-webhook-token.yaml") +
		result("http/exposures/tokens/stripe/stripe-secret-key.yaml", leaked+"'")
	results := result("http/misconfiguration/cookies-without-httponly.yaml", "sid="+sid)
	j := testJob(job.Attack, "https://site.example/")
	j.Headers = session
	for name, files := range map[string]map[string]string{
		"from the key check":  {"keys.jsonl": keys, "results.jsonl": results},
		"from nuclei's run":   {"results.jsonl": keys + results},
		"from every step too": {"results.jsonl": results, "dast.jsonl": keys},
	} {
		t.Run(name, func(t *testing.T) {
			work := t.TempDir()
			for file, content := range files {
				if err := os.WriteFile(filepath.Join(work, file), []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			found, err := nuclei.New().Findings(t.Context(), j, work)
			if err != nil {
				t.Fatalf("Findings: %v", err)
			}
			got := slices.Sorted(maps.Keys(byRule(found)))
			if want := []string{"cookies-without-httponly", "stripe-secret-key"}; !slices.Equal(got, want) {
				t.Errorf("rules %q, want %q", got, want)
			}
		})
	}
	// Without a session nothing a template names can be the owner's.
	j.Headers = nil
	found, err := nuclei.New().Findings(t.Context(), j, workWithResults(t, keys+results))
	if err != nil || len(found) != 7 {
		t.Errorf("Findings without a session = %d findings, %v, want all 7", len(found), err)
	}
}
