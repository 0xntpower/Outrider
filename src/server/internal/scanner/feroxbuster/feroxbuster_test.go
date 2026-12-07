package feroxbuster_test

import (
	"encoding/json"
	"io"
	"maps"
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
	"outrider/internal/scanner/feroxbuster"
	"outrider/internal/scanner/job"
)

const proxy = "http://outrider-egress:3128"

// The session the fixtures' runs sent, as job.json would carry it.
var fixtureSession = job.Headers{
	{Name: "Cookie", Value: "outrider_session=dummy-s3cr3t-cookie"},
	{Name: "X-Outrider-Probe", Value: "probe-s3cr3t-value"},
}

func testJob(level job.Level, urls ...string) job.Job {
	return job.Job{
		ID:       "7-feroxbuster",
		ScanID:   7,
		Scanner:  feroxbuster.Name,
		Level:    level,
		URLs:     urls,
		Proxy:    proxy,
		Deadline: time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC),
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

// run returns the arguments and the standard input of the one step's run for
// j by a, and the work directory it runs in.
func run(t *testing.T, a feroxbuster.Adapter, j job.Job) (args []string, stdin, work string) {
	t.Helper()
	steps, err := a.Steps(j)
	if err != nil {
		t.Fatalf("Steps: %v", err)
	}
	if len(steps) != 1 {
		t.Fatalf("%d steps, want one", len(steps))
	}
	work = t.TempDir()
	cmd, err := steps[0].Command(t.Context(), work, j.Deadline)
	if err != nil {
		t.Fatalf("the step's Command: %v", err)
	}
	if cmd.Args[0] != "feroxbuster" || cmd.Dir != work {
		t.Fatalf("command %q in %q, want feroxbuster in the work directory %q", cmd.Args[0], cmd.Dir, work)
	}
	if cmd.Stdin == nil {
		t.Fatal("the command reads nothing on stdin")
	}
	in, err := io.ReadAll(cmd.Stdin)
	if err != nil {
		t.Fatal(err)
	}
	return cmd.Args[1:], string(in), work
}

// wantArgs fails t unless args hold each flag with exactly the value given,
// once, and each flag in bare, and none in absent.
func wantArgs(t *testing.T, args []string, pairs map[string]string, bare, absent []string) {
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
	for _, flag := range absent {
		for _, arg := range args {
			if arg == flag || strings.HasPrefix(arg, flag+"=") {
				t.Errorf("args %q hold %s", args, arg)
			}
		}
	}
}

// The flags every run carries: the URLs on stdin, every request through
// egress with no certificate checked, the job's rate over one directory at a
// time, only guessed paths, and JSON results in the work directory with no
// banner, so no update check.
func commonArgs(work string) map[string]string {
	return map[string]string{
		"--proxy":      proxy,
		"--rate-limit": "20",
		"--threads":    "4",
		"--scan-limit": "1",
		"--output":     filepath.Join(work, "results.jsonl"),
	}
}

var commonFlags = []string{"--stdin", "--insecure", "--dont-extract-links", "--json", "--silent"}

// Never at either level: a time limit, which at v2.14.0 ends the run with
// exit code 1 as an interrupt does, while the runner's deadline stops it
// instead. Nor the wildcard filter off, a method but GET, or a status left
// out of the results, which Plan B counts 403s and 429s from.
var neverFlags = []string{"--time-limit", "--dont-filter", "-D", "--methods", "-m", "--filter-status", "-C"}

func TestStepsSafe(t *testing.T) {
	j := testJob(job.Safe, "https://site.example/", "http://other.example:8080/app")
	steps, err := feroxbuster.New().Steps(j)
	if err != nil {
		t.Fatalf("Steps: %v", err)
	}
	if len(steps) != 1 || steps[0].Name != "feroxbuster" || steps[0].Share != 1 || steps[0].Phase != "content discovery" {
		t.Fatalf("steps = %+v, want one named feroxbuster with a share of 1", steps)
	}
	args, stdin, work := run(t, feroxbuster.New(), j)
	pairs := commonArgs(work)
	pairs["--wordlist"] = "/wordlists/common.txt"
	wantArgs(t, args, pairs, slices.Concat(commonFlags, []string{"--no-recursion"}), slices.Concat(neverFlags, []string{"--depth", "--headers"}))
	if want := "https://site.example/\nhttp://other.example:8080/app\n"; stdin != want {
		t.Errorf("stdin = %q, want %q", stdin, want)
	}
}

// An Attack job adds raft-small-words.txt to Safe's common.txt, whose file
// names, web.config among them, it lacks.
func TestStepsAttackRecursesTwoDeep(t *testing.T) {
	args, _, work := run(t, feroxbuster.New(), testJob(job.Attack, "https://site.example/"))
	pairs := commonArgs(work)
	pairs["--depth"] = "2"
	wantArgs(t, args, pairs, commonFlags, slices.Concat(neverFlags, []string{"--no-recursion"}))
	want := []string{"/wordlists/common.txt", "/wordlists/raft-small-words.txt"}
	if got := valuesOf(args, "--wordlist"); !slices.Equal(got, want) {
		t.Errorf("args %q give --wordlist %q, want %q", args, got, want)
	}
}

// Over Tor at 5 requests a second Attack's list takes about 2.4 hours a
// directory, so a Tor job takes Safe's common.txt at both levels, and Attack
// keeps its recursion (scan's limits.go says why).
func TestStepsOverTorTakeTheSafeWordlist(t *testing.T) {
	for level, depth := range map[job.Level]string{job.Safe: "", job.Attack: "2"} {
		j := testJob(level, "https://site.example/")
		j.Tor = true
		args, _, _ := run(t, feroxbuster.New(), j)
		if got := valuesOf(args, "--wordlist"); !slices.Equal(got, []string{"/wordlists/common.txt"}) {
			t.Errorf("a Tor %v job's --wordlist = %q, want common.txt alone", level, got)
		}
		if got := valuesOf(args, "--depth"); depth != "" && !slices.Equal(got, []string{depth}) {
			t.Errorf("a Tor %v job's --depth = %q, want %s", level, got, depth)
		}
		if recurses := !slices.Contains(args, "--no-recursion"); recurses != (depth != "") {
			t.Errorf("a Tor %v job recurses %v, want %v", level, recurses, depth != "")
		}
	}
}

// Each header is one argument, joined to its flag by =, since a name may
// start with a hyphen, which feroxbuster would read as a flag of its own.
func TestStepsPassTheSession(t *testing.T) {
	j := testJob(job.Safe, "https://site.example/")
	j.Headers = append(slices.Clone(fixtureSession), job.Header{Name: "-Odd", Value: "a, b"})
	args, _, _ := run(t, feroxbuster.NewWithWordlists(wordlists(t)), j)
	var got []string
	for _, arg := range args {
		if value, ok := strings.CutPrefix(arg, "--headers="); ok {
			got = append(got, value)
		}
	}
	want := []string{
		"Cookie: outrider_session=dummy-s3cr3t-cookie",
		"X-Outrider-Probe: probe-s3cr3t-value",
		"-Odd: a, b",
	}
	if !slices.Equal(got, want) {
		t.Errorf("--headers= values %q, want %q", got, want)
	}
	if slices.Contains(args, "--headers") || slices.Contains(args, "-H") {
		t.Errorf("args %q pass a header as a separate argument", args)
	}
}

// SecLists 2026.2's common.txt, the Safe wordlist, holds lat_signout, logoff,
// logout, signoff and signout, and many sites end the session on a GET of
// one. A job with a session reads a copy of each wordlist in its work
// directory, which the runner removes, without the words job.LogoutPath
// matches as a path, and keeps every other word. A job without a session
// reads the image's lists as they are.
func TestWordlistWithASessionLeavesOutLogout(t *testing.T) {
	dir := t.TempDir()
	lists := map[string]string{
		"common.txt":           "admin\nlat_signout\nlogoff\nlogin\nlogout\nsignoff\nsignout\nsignup\n",
		"raft-small-words.txt": "LogOut\nlog_out\nSign-Out\nlogout.php\ndologout\nlogo\nblog",
	}
	for name, words := range lists {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(words), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	kept := map[string]string{
		"common.txt":           "admin\nlogin\nsignup\n",
		"raft-small-words.txt": "logo\nblog",
	}
	j := testJob(job.Attack, "https://site.example/")
	j.Headers = fixtureSession
	args, _, work := run(t, feroxbuster.NewWithWordlists(dir), j)
	want := []string{filepath.Join(work, "common.txt"), filepath.Join(work, "raft-small-words.txt")}
	if got := valuesOf(args, "--wordlist"); !slices.Equal(got, want) {
		t.Fatalf("args %q give --wordlist %q, want the copies %q", args, got, want)
	}
	for name, words := range kept {
		if b, err := os.ReadFile(filepath.Join(work, name)); err != nil || string(b) != words {
			t.Errorf("the copy of %s holds %q, %v, want %q", name, b, err, words)
		}
		if b, err := os.ReadFile(filepath.Join(dir, name)); err != nil || string(b) != lists[name] {
			t.Errorf("the image's %s holds %q, %v, want it whole", name, b, err)
		}
	}

	j.Headers = nil
	args, _, work = run(t, feroxbuster.NewWithWordlists(dir), j)
	want = []string{filepath.Join(dir, "common.txt"), filepath.Join(dir, "raft-small-words.txt")}
	if got := valuesOf(args, "--wordlist"); !slices.Equal(got, want) {
		t.Errorf("without a session, args %q give --wordlist %q, want the image's %q", args, got, want)
	}
	if entries, err := os.ReadDir(work); err != nil || len(entries) != 0 {
		t.Errorf("without a session, the work directory holds %v, %v, want nothing", entries, err)
	}

	// A session job whose wordlist cannot be read never runs.
	j.Headers = fixtureSession
	steps, err := feroxbuster.NewWithWordlists(t.TempDir()).Steps(j)
	if err != nil {
		t.Fatalf("Steps: %v", err)
	}
	if cmd, err := steps[0].Command(t.Context(), t.TempDir(), j.Deadline); err == nil {
		t.Errorf("the step's Command = %q, want an error for the missing wordlist", cmd.Args)
	}
}

// job.ParseStartURL's tests hold every start URL it refuses. The bad host
// here shows its error gets through.
func TestStepsRefuseABadJob(t *testing.T) {
	for name, change := range map[string]func(*job.Job){
		"bad proxy":      func(j *job.Job) { j.Proxy = "http://a,b:3128" },
		"no rate":        func(j *job.Job) { j.Rate.RequestsPerSecond = 0 },
		"no concurrency": func(j *job.Job) { j.Rate.Concurrency = 0 },
		"no URL":         func(j *job.Job) { j.URLs = nil },
		"bad start URL":  func(j *job.Job) { j.URLs = []string{"https://site.example/", "https://a_b.example/"} },
		"no level":       func(j *job.Job) { j.Level = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			j := testJob(job.Safe, "https://site.example/")
			change(&j)
			if _, err := feroxbuster.New().Steps(j); err == nil {
				t.Fatal("Steps accepted the job")
			}
		})
	}
}

func TestExitOK(t *testing.T) {
	// feroxbuster exits 0 when its run finished, and 1 when an error or an
	// interrupt ended it.
	for code, want := range map[int]bool{0: true, 1: false, 2: false, 255: false} {
		if got := feroxbuster.New().ExitOK(code); got != want {
			t.Errorf("ExitOK(%d) = %v, want %v", code, got, want)
		}
	}
}

// fakeTool puts a feroxbuster that runs script on PATH.
func fakeTool(t *testing.T, script string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "feroxbuster"), []byte("#!/bin/sh\n"+script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
}

// What feroxbuster 2.14.0 prints for --version.
const versionScript = `if [ "$1" = --version ] && [ "$#" = 1 ]
then
  echo 'feroxbuster 2.14.0'
  exit 0
fi
exit 1
`

// wordlists returns a directory holding both wordlists but those named in
// missing.
func wordlists(t *testing.T, missing ...string) string {
	t.Helper()
	dir := t.TempDir()
	for _, name := range []string{"common.txt", "raft-small-words.txt"} {
		if slices.Contains(missing, name) {
			continue
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte("admin\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestVersionReadsWhatItPrints(t *testing.T) {
	fakeTool(t, versionScript)
	a := feroxbuster.NewWithWordlists(wordlists(t))
	v, err := a.Version(t.Context())
	if err != nil || v != "2.14.0" {
		t.Fatalf("Version = %q, %v, want 2.14.0", v, err)
	}
	if err := a.Check(t.Context()); err != nil {
		t.Fatalf("Check: %v", err)
	}
}

func TestCheckFailsWithoutAWordlist(t *testing.T) {
	for name, setup := range map[string]func(t *testing.T) string{
		"no Safe wordlist": func(t *testing.T) string {
			fakeTool(t, versionScript)
			return wordlists(t, "common.txt")
		},
		"no Attack wordlist": func(t *testing.T) string {
			fakeTool(t, versionScript)
			return wordlists(t, "raft-small-words.txt")
		},
		"a tool that exits with an error": func(t *testing.T) string {
			fakeTool(t, "echo 'error: unexpected argument' >&2\nexit 2\n")
			return wordlists(t)
		},
		"a tool that prints no version": func(t *testing.T) string {
			fakeTool(t, "echo hello\n")
			return wordlists(t)
		},
	} {
		t.Run(name, func(t *testing.T) {
			if err := feroxbuster.NewWithWordlists(setup(t)).Check(t.Context()); err == nil {
				t.Fatal("Check passed")
			}
		})
	}
}

func workWithResults(t *testing.T, results string) string {
	t.Helper()
	work := t.TempDir()
	if err := os.WriteFile(filepath.Join(work, "results.jsonl"), []byte(results), 0o600); err != nil {
		t.Fatal(err)
	}
	return work
}

// response is one response line of feroxbuster's results for url, with
// status and the fields feroxbuster 2.14.0 writes, changed by extra.
func response(t *testing.T, url string, status int, extra map[string]any) string {
	t.Helper()
	fields := map[string]any{
		"type": "response", "url": url, "original_url": "https://site.example/", "path": url,
		"wildcard": false, "status": status, "method": "GET", "content_length": 153,
		"line_count": 7, "word_count": 12, "headers": map[string]string{"server": "nginx"},
		"extension": "", "truncated": false, "timestamp": 1.7650512e9,
	}
	maps.Copy(fields, extra)
	b, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	return string(b) + "\n"
}

func findings(t *testing.T, results string) []finding.Finding {
	t.Helper()
	found, err := feroxbuster.New().Findings(t.Context(), testJob(job.Safe, "https://site.example/"), workWithResults(t, results))
	if err != nil {
		t.Fatalf("Findings: %v", err)
	}
	return found
}

// locations returns the URL of every location of found, by rule.
func locations(found []finding.Finding) map[string][]string {
	byRule := make(map[string][]string)
	for i := range found {
		for _, l := range found[i].Locations {
			byRule[found[i].RuleID] = append(byRule[found[i].RuleID], l.URL)
		}
	}
	return byRule
}

// Only an answer that shows the path is there is a discovery: a success, a
// redirect, or a refusal of access. 404 and 405 say it is not, and 429 and
// 5xx answers say nothing about it.
func TestFindingsSkipStatusesThatAreNoDiscovery(t *testing.T) {
	var results strings.Builder
	kept := []int{200, 204, 299, 301, 302, 307, 308, 401, 403}
	skipped := []int{100, 304, 400, 404, 405, 429, 500, 503}
	for _, status := range slices.Concat(kept, skipped) {
		results.WriteString(response(t, "https://site.example/s"+strconv.Itoa(status), status, nil))
	}
	got := locations(findings(t, results.String()))["discovered-path"]
	want := make([]string, 0, len(kept))
	for _, status := range kept {
		want = append(want, "https://site.example/s"+strconv.Itoa(status))
	}
	if !slices.Equal(got, want) {
		t.Errorf("discovered %q, want %q", got, want)
	}
}

func TestSensitiveSuffixes(t *testing.T) {
	sensitive := []string{"backup.zip", "config.bak", ".env", "web.config", "index.php~", "DB.SQL", "site.tar.gz", "a/b/settings.ini"}
	plain := []string{"index.php", "app/", "environment", "backup.zip/", "configs"}
	var results strings.Builder
	for _, p := range slices.Concat(sensitive, plain) {
		results.WriteString(response(t, "https://site.example/"+p, 200, nil))
	}
	byRule := locations(findings(t, results.String()))
	for rule, paths := range map[string][]string{"sensitive-file": sensitive, "discovered-path": plain} {
		want := make([]string, 0, len(paths))
		for _, p := range paths {
			want = append(want, "https://site.example/"+p)
		}
		if got := byRule[rule]; !slices.Equal(got, want) {
			t.Errorf("%s at %q, want %q", rule, got, want)
		}
	}
}

// Each rule is one finding a host, as the server would store it, with the
// paths as its locations.
func TestFindingsAreOneARuleAndHost(t *testing.T) {
	found := findings(t, response(t, "https://site.example/a", 200, nil)+
		response(t, "https://Site.Example./b", 403, map[string]any{"content_length": 0})+
		response(t, "https://other.example/web.config", 200, nil)+
		response(t, "https://site.example/old.bak", 301, map[string]any{"method": "GET", "content_length": 169}))
	want := []finding.Finding{
		{
			Scanner: "feroxbuster", RuleID: "sensitive-file", Host: "other.example",
			Title: "Backup or configuration file", Severity: finding.Medium, CWE: 538,
			Locations:     []finding.Location{{URL: "https://other.example/web.config", Method: "GET", Evidence: "HTTP 200, 153 bytes"}},
			LocationCount: 1,
		},
		{
			Scanner: "feroxbuster", RuleID: "discovered-path", Host: "site.example",
			Title: "Discovered path", Severity: finding.Info,
			Locations: []finding.Location{
				{URL: "https://site.example/a", Method: "GET", Evidence: "HTTP 200, 153 bytes"},
				{URL: "https://Site.Example./b", Method: "GET", Evidence: "HTTP 403, 0 bytes"},
				{URL: "https://site.example/old.bak", Method: "GET", Evidence: "HTTP 301, 169 bytes"},
			},
			LocationCount: 3,
		},
	}
	if len(found) != len(want) {
		t.Fatalf("findings %+v, want %d", found, len(want))
	}
	for i := range want {
		got := found[i]
		if got.Description == "" || (got.RuleID == "sensitive-file") != (got.Solution != "") {
			t.Errorf("finding %d has the description %q and the solution %q", i, got.Description, got.Solution)
		}
		got.Description, got.Solution = "", ""
		if !reflect.DeepEqual(got, want[i]) {
			t.Errorf("finding %d = %+v, want %+v", i, got, want[i])
		}
	}
}

// A sensitive name is a backup or configuration file only when the site
// serves it. A refusal or a redirect is often a rule that matches the name,
// as nginx's deny of dotfiles, Apache's of .ht* or a WAF's, answered whether
// the file exists or not, and a redirect of a backup's name often leads to a
// login page. Those stay discovered paths.
func TestFindingsReportASensitiveFileOnlyWhenServed(t *testing.T) {
	var results strings.Builder
	served := map[string]int{"web.config": 200, "dump.sql": 206}
	refused := map[string]int{".env": 403, "backup.sql": 401, "old.bak": 301, "site.tar.gz": 302, "config.ini": 307, "db.7z": 308}
	for _, paths := range []map[string]int{served, refused} {
		for _, p := range slices.Sorted(maps.Keys(paths)) {
			results.WriteString(response(t, "https://site.example/"+p, paths[p], nil))
		}
	}
	byRule := locations(findings(t, results.String()))
	for rule, paths := range map[string]map[string]int{"sensitive-file": served, "discovered-path": refused} {
		want := make([]string, 0, len(paths))
		for _, p := range slices.Sorted(maps.Keys(paths)) {
			want = append(want, "https://site.example/"+p)
		}
		if got := byRule[rule]; !slices.Equal(got, want) {
			t.Errorf("%s at %q, want %q", rule, got, want)
		}
	}
}

// A run that found nothing, or was stopped before feroxbuster opened its
// output, leaves no results file.
func TestFindingsWithoutResults(t *testing.T) {
	found, err := feroxbuster.New().Findings(t.Context(), testJob(job.Safe, "https://site.example/"), t.TempDir())
	if err != nil || len(found) != 0 {
		t.Fatalf("Findings = %v, %v, want none", found, err)
	}
}

func TestFindingsRefuseMalformedResults(t *testing.T) {
	for name, line := range map[string]string{
		"not JSON":      "{\"type\":\"response\",\"url\":\n",
		"no host":       response(t, "/a", 200, nil),
		"not a URL":     response(t, "https://site.example/%zz", 200, nil),
		"no method":     response(t, "https://site.example/a", 200, map[string]any{"method": ""}),
		"status a word": response(t, "https://site.example/a", 200, map[string]any{"status": "OK"}),
	} {
		t.Run(name, func(t *testing.T) {
			good := response(t, "https://site.example/good", 200, nil)
			found, err := feroxbuster.New().Findings(t.Context(), testJob(job.Safe, "https://site.example/"), workWithResults(t, good+line+good))
			if err == nil {
				t.Fatal("Findings accepted the line")
			}
			if len(found) != 1 || found[0].LocationCount != 1 {
				t.Fatalf("findings %+v, want the good path around the bad line", found)
			}
		})
	}
}

// The results open with feroxbuster's configuration, session included, and
// each response quotes its headers, which can echo the request's. Findings
// reads neither.
func TestFindingsTakeNothingThatCarriesTheSession(t *testing.T) {
	const secret = "s3cr3t-session-value"
	config := `{"type":"configuration","headers":{"Cookie":"outrider_session=` + secret + `"},"proxy":"http://outrider-egress:3128"}` + "\n"
	results := config + response(t, "https://site.example/a", 200, map[string]any{
		"headers": map[string]string{"set-cookie": "outrider_session=" + secret, "x-echo": secret},
	})
	found := findings(t, results)
	if len(found) != 1 {
		t.Fatalf("findings %+v, want one", found)
	}
	out, err := json.Marshal(found)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), secret) {
		t.Fatalf("the finding carries the session: %s", out)
	}
}

// feroxbuster requests each start URL itself first, and reports it with the
// start URL as its own original URL. The start URL is no discovery.
func TestFindingsLeaveOutTheStartURL(t *testing.T) {
	found := findings(t, response(t, "https://site.example/", 200, nil)+
		response(t, "https://site.example/shop/", 200, map[string]any{"original_url": "https://site.example/shop/"})+
		response(t, "https://site.example/shop/admin", 200, map[string]any{"original_url": "https://site.example/shop/"}))
	if got, want := locations(found)["discovered-path"], []string{"https://site.example/shop/admin"}; !slices.Equal(got, want) {
		t.Errorf("discovered %q, want %q", got, want)
	}
}

// fixture returns the named fixture, recorded from a feroxbuster 2.14.0 run
// of the step's command through egress against the test target, through the
// runner in a test stack, with fixtureSession as the job's session.
func fixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func byRule(found []finding.Finding) map[string]finding.Finding {
	rules := make(map[string]finding.Finding, len(found))
	for i := range found {
		rules[found[i].RuleID] = found[i]
	}
	return rules
}

// The Safe fixture is a whole Safe run: the unlinked /web.config, a line of
// common.txt, and the paths the test target serves, /app among them, the
// catch-all linked from nowhere, which answers its redirect to /app/.
func TestFindingsFromFixture(t *testing.T) {
	found := findings(t, fixture(t, "testtarget_safe.jsonl"))
	rules := byRule(found)
	if len(found) != 2 || len(rules) != 2 {
		t.Fatalf("findings %+v, want one of each rule", found)
	}
	sensitive := rules["sensitive-file"]
	if sensitive.Host != "testtarget" || sensitive.Severity != finding.Medium || sensitive.CWE != 538 ||
		!reflect.DeepEqual(sensitive.Locations, []finding.Location{{URL: "https://testtarget/web.config", Method: "GET", Evidence: "HTTP 200, 422 bytes"}}) {
		t.Errorf("sensitive-file = %+v, want /web.config on testtarget, medium, CWE 538", sensitive)
	}
	discovered := rules["discovered-path"]
	if discovered.Host != "testtarget" || discovered.Severity != finding.Info || discovered.CWE != 0 {
		t.Errorf("discovered-path = %+v, want info on testtarget with no CWE", discovered)
	}
	paths := make([]string, 0, len(discovered.Locations))
	for _, l := range discovered.Locations {
		if l.Method != http.MethodGet || !strings.HasPrefix(l.Evidence, "HTTP ") {
			t.Errorf("location %+v, want GET with the status as evidence", l)
		}
		if l.URL == "https://testtarget/app" && l.Evidence != "HTTP 301, 169 bytes" {
			t.Errorf("/app has the evidence %q, want its redirect", l.Evidence)
		}
		paths = append(paths, strings.TrimPrefix(l.URL, "https://testtarget"))
	}
	want := []string{"/.git", "/.git/config", "/app", "/contact", "/index.html", "/search", "/static"}
	if !slices.Equal(paths, want) || discovered.LocationCount != len(want) {
		t.Errorf("discovered %q (%d), want %q, and never the start URL itself", paths, discovered.LocationCount, want)
	}
}

// Review Focus 1: a single-page site's catch-all answers 200 to every path.
// The Attack fixture's run requested 43,904 paths under /app/, the 43,898 its
// statistics expect of a directory and its wildcard probes, and the test
// target answered every one with the same shell. feroxbuster's wildcard
// filter kept them all out of its results, which hold /app, its redirect,
// alone. A response feroxbuster marks as a wildcard is left out too.
func TestFindingsLeaveOutWildcardResponses(t *testing.T) {
	wildcard := response(t, "https://testtarget/app/anything", 200, map[string]any{"original_url": "https://testtarget/", "wildcard": true})
	found := findings(t, fixture(t, "testtarget_attack.jsonl")+wildcard)
	if len(found) == 0 {
		t.Fatal("no findings")
	}
	for i := range found {
		f := &found[i]
		if f.LocationCount != len(f.Locations) {
			t.Errorf("%s counts %d locations and lists %d", f.RuleID, f.LocationCount, len(f.Locations))
		}
		for _, l := range f.Locations {
			if strings.HasPrefix(l.URL, "https://testtarget/app/") && l.URL != "https://testtarget/app/" {
				t.Errorf("%s at %s, under the catch-all", f.RuleID, l.URL)
			}
		}
	}
}

// The runner stops feroxbuster with SIGTERM, which ends it at once: it saves
// no state and writes no statistics, but has flushed each response it found
// to its results as it went. The stopped fixture is a Safe run stopped at a
// deadline 30 s away, which found /.git and /.git/config.
func TestFindingsKeepWhatAStoppedRunLeft(t *testing.T) {
	results := fixture(t, "testtarget_safe_stopped.jsonl")
	if strings.Contains(results, `"type":"statistics"`) {
		t.Error("the stopped fixture holds statistics, which a run stopped with SIGTERM never writes")
	}
	want := []string{"https://testtarget/.git", "https://testtarget/.git/config"}
	if got := locations(findings(t, results))["discovered-path"]; !slices.Equal(got, want) {
		t.Errorf("discovered %q, want %q", got, want)
	}
	// A run killed mid-line leaves its last line cut off. What came before
	// the cut still counts.
	cut := results + `{"type":"response","url":"https://testtarget/ap`
	found, err := feroxbuster.New().Findings(t.Context(), testJob(job.Safe, "https://testtarget/"), workWithResults(t, cut))
	if err == nil {
		t.Error("Findings reported no error for a cut-off line")
	}
	if got := locations(found)["discovered-path"]; !slices.Equal(got, want) {
		t.Errorf("discovered %q before the cut, want %q", got, want)
	}
}

// A run that writes more than the 64 MiB of results Findings reads keeps the
// findings in their first 64 MiB, which once refused the whole file, and
// leaves out the line the limit cuts and every line after it. Its step then
// says the run ended short, so the runner times the job out with every
// finding partial and a comparison never takes a path past the limit as
// gone. A run within the limit, or with no results, is whole.
//
// The file is written a line at a time, and only the size check of Short
// takes a file grown by Truncate: Findings reads lines, and the zeros
// Truncate adds would be one line over the 1 MiB a line may hold.
func TestFindingsPastTheLimitKeepTheFirstAndEndShort(t *testing.T) {
	const limit = 64 << 20
	first := response(t, "https://site.example/first", 200, nil)
	work := t.TempDir()
	f, err := os.Create(filepath.Join(work, "results.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	// Lines of no finding, each under the 1 MiB a line may hold, up to 50
	// bytes short of the limit, then a response the limit cuts and one
	// wholly past it.
	pad := func(n int) string {
		return `{"type":"statistics","pad":"` + strings.Repeat("a", n) + `"}` + "\n"
	}
	block, overhead := pad(100_000), len(pad(0))
	size := 0
	write := func(s string) {
		n, err := f.WriteString(s)
		if err != nil {
			t.Fatal(err)
		}
		size += n
	}
	write(first)
	for size+len(block) < limit-100 {
		write(block)
	}
	write(pad(limit - 50 - size - overhead))
	write(response(t, "https://site.example/cut", 200, nil))
	write(response(t, "https://site.example/past", 200, nil))
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	found, err := feroxbuster.New().Findings(t.Context(), testJob(job.Safe, "https://site.example/"), work)
	if err != nil {
		t.Fatalf("Findings: %v", err)
	}
	if got, want := locations(found)["discovered-path"], []string{"https://site.example/first"}; !slices.Equal(got, want) {
		t.Errorf("discovered %q, want %q, the path before the limit alone", got, want)
	}
	steps, err := feroxbuster.New().Steps(testJob(job.Safe, "https://site.example/"))
	if err != nil {
		t.Fatalf("Steps: %v", err)
	}
	grown := workWithResults(t, first)
	if err := os.Truncate(filepath.Join(grown, "results.jsonl"), limit+1); err != nil {
		t.Fatal(err)
	}
	if err := steps[0].Short(grown); err == nil || !strings.Contains(err.Error(), "first 67108864") {
		t.Errorf("Short past the limit = %v, want an error that says what was read", err)
	}
	if err := steps[0].Short(workWithResults(t, first)); err != nil {
		t.Errorf("Short within the limit = %v, want none", err)
	}
	if err := steps[0].Short(t.TempDir()); err != nil {
		t.Errorf("Short with no results = %v, want none", err)
	}
}
