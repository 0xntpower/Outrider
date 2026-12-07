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
	"outrider/internal/scanner/runner"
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
// out of the results, which Plan B counts 403s, 429s and 503s from.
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

// fixture returns the named fixture. Each testtarget_ fixture was recorded
// from a feroxbuster 2.14.0 run of the step's command through egress against
// the test target, through the runner in a test stack, with fixtureSession as
// the job's session. Each site_ fixture was recorded from a run of the pinned
// feroxbuster with a Safe step's flags, straight at a throwaway site on
// http://site:8080/ with no egress and no session, which the test that reads
// it describes.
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

// resultsPastTheLimit returns a work directory whose results are larger than
// the 64 MiB Findings and Observe read: the lines of before, lines of no
// finding and no answer up to 50 bytes short of the limit, then the lines of
// after, the first of which the limit cuts. The file is written a line at a
// time, each line under the 1 MiB a line may hold.
func resultsPastTheLimit(t *testing.T, before, after []string) string {
	t.Helper()
	const limit = 64 << 20
	work := t.TempDir()
	f, err := os.Create(filepath.Join(work, "results.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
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
	for _, line := range before {
		write(line)
	}
	for size+len(block) < limit-100 {
		write(block)
	}
	write(pad(limit - 50 - size - overhead))
	for _, line := range after {
		write(line)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	return work
}

// A run that writes more than the 64 MiB of results Findings reads keeps the
// findings in their first 64 MiB, which once refused the whole file, and
// leaves out the line the limit cuts and every line after it. Its step then
// says the run ended short, so the runner times the job out with every
// finding partial and a comparison never takes a path past the limit as
// gone. A run within the limit, or with no results, is whole.
//
// Only the size check of Short takes a file grown by Truncate: Findings reads
// lines, and the zeros Truncate adds would be one line over the 1 MiB a line
// may hold.
func TestFindingsPastTheLimitKeepTheFirstAndEndShort(t *testing.T) {
	const limit = 64 << 20
	first := response(t, "https://site.example/first", 200, nil)
	work := resultsPastTheLimit(t, []string{first}, []string{
		response(t, "https://site.example/cut", 200, nil), response(t, "https://site.example/past", 200, nil),
	})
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

// The runner reaches Observe through runner.Observer alone, so a signature
// that drifted from it would go unseen.
var _ runner.Observer = feroxbuster.Adapter{}

func observe(t *testing.T, work string) job.Answers {
	t.Helper()
	seen, err := feroxbuster.New().Observe(t.Context(), testJob(job.Safe, "https://site.example/"), work)
	if err != nil {
		t.Fatalf("Observe: %v", err)
	}
	if seen.Answers == nil || seen.Certificates != nil {
		t.Fatalf("Observe = %+v, want answers alone", seen)
	}
	return *seen.Answers
}

// statistics returns the statistics line of a fixture's results.
func statistics(t *testing.T, results string) map[string]any {
	t.Helper()
	for line := range strings.Lines(results) {
		var fields map[string]any
		if err := json.Unmarshal([]byte(line), &fields); err != nil {
			t.Fatal(err)
		}
		if fields["type"] == "statistics" {
			return fields
		}
	}
	t.Fatal("the fixture holds no statistics")
	return nil
}

// Each response the run kept is an answer, the start URL's own among them,
// and each 403, 429 or 503 a blocked one, but not a 502, which is egress's
// own answer when it cannot reach the site. The Safe fixture's nine are 200s and
// 301s. The Attack fixture adds /.git/ and /static/, which the test target
// refuses as directories with no index. A response feroxbuster marks as its
// wildcard is no answer of the site's.
func TestObserveCountsFeroxbusterAnswers(t *testing.T) {
	wildcard := response(t, "https://testtarget/app/anything", 403, map[string]any{"original_url": "https://testtarget/", "wildcard": true})
	for name, want := range map[string]job.Answers{
		"testtarget_safe.jsonl":   {Total: 9, Requests: 4760},
		"testtarget_attack.jsonl": {Total: 11, Blocked: 2, Requests: 175621},
	} {
		if got := observe(t, workWithResults(t, fixture(t, name)+wildcard)); got != want {
			t.Errorf("%s: Observe = %+v, want %+v", name, got, want)
		}
	}
	got := observe(t, workWithResults(t, response(t, "https://site.example/a", 429, nil)+response(t, "https://site.example/b", 403, nil)+
		response(t, "https://site.example/c", 503, nil)+response(t, "https://site.example/d", 404, nil)+
		response(t, "https://site.example/e", 502, nil)))
	if want := (job.Answers{Total: 5, Blocked: 3}); got != want {
		t.Errorf("Observe = %+v, want %+v, a 429, a 403 and a 503 blocked", got, want)
	}
}

// Ruling R4: a run the runner stopped with SIGTERM writes no statistics, but
// every response it kept before the stop is in its results, one whole line
// each, since feroxbuster writes and flushes each line at once. The stopped
// fixture holds the start URL, /.git and /.git/config. A run stopped in the
// middle of writing a line leaves that line unfinished, with no line break
// after it, and the lines before it still count, as Findings keeps their
// findings.
func TestObserveCountsWhatAStoppedRunLeft(t *testing.T) {
	results := fixture(t, "testtarget_safe_stopped.jsonl")
	if strings.Contains(results, `"type":"statistics"`) {
		t.Fatal("the stopped fixture holds statistics, which a run stopped with SIGTERM never writes")
	}
	if got, want := observe(t, workWithResults(t, results)), (job.Answers{Total: 3}); got != want {
		t.Errorf("Observe = %+v, want %+v", got, want)
	}
	cut := results + `{"type":"response","url":"https://testtarget/ap`
	if got, want := observe(t, workWithResults(t, cut)), (job.Answers{Total: 3}); got != want {
		t.Errorf("Observe of a run cut mid-line = %+v, want %+v, the whole lines before the cut", got, want)
	}
}

// Of results past the 64 MiB it reads, Observe counts the answers in their
// first 64 MiB, as Findings takes their findings, and neither the one the
// limit cuts nor one wholly past it.
func TestObservePastTheLimitCountsTheFirst(t *testing.T) {
	work := resultsPastTheLimit(t,
		[]string{response(t, "https://site.example/a", 200, nil), response(t, "https://site.example/b", 403, nil)},
		[]string{response(t, "https://site.example/cut", 403, nil), response(t, "https://site.example/past", 403, nil)})
	if got, want := observe(t, work), (job.Answers{Total: 2, Blocked: 1}); got != want {
		t.Errorf("Observe = %+v, want %+v, the answers before the limit alone", got, want)
	}
}

// Review Focus 1: a site that answers 403 to every path it does not have, as
// S3 behind CloudFront does. The fixture's site answered its home page and
// four of common.txt's paths with a 200, and every other path with a 403 and
// S3's AccessDenied body. feroxbuster's probes learned that 403 as the site's
// answer to a missing path, so its wildcard filter left all 4,747 out of its
// results, and Observe counts none of them.
func TestObserveFeroxbusterLeavesOutWildcardAnswers(t *testing.T) {
	results := fixture(t, "site_403_every_missing_path.jsonl")
	if stats := statistics(t, results); stats["status_403s"] != 4753.0 || stats["wildcards_filtered"] != 4747.0 {
		t.Fatalf("the fixture's statistics %v, want the 4,753 403s it got, 4,747 of them filtered", stats)
	}
	if got, want := observe(t, workWithResults(t, results)), (job.Answers{Total: 5, Requests: 4760}); got != want {
		t.Errorf("Observe = %+v, want %+v, no blocked answer", got, want)
	}
}

// Carried risk 1: a site that answers every path, its start URL included,
// with a 403 and one Cloudflare challenge page. feroxbuster's probes learn the
// page as the site's answer to a missing path, so its filter leaves out every
// answer, the start URL's own too, and the fixture's results hold its
// configuration and statistics alone. feroxbuster 2.14.0 writes nothing of
// its wildcard decisions to its results, so a run that kept no answer is
// counted from its statistics: all 4,760 answers, every one a 403. The site
// above kept its home page and four paths, so its 403s stay out of its
// counts. A run the runner stopped writes no statistics, and with no answer
// kept its counts are zero, which show nothing either way.
func TestObserveOfASiteThatChallengesEveryPath(t *testing.T) {
	results := fixture(t, "site_challenge_every_path.jsonl")
	if stats := statistics(t, results); stats["status_403s"] != 4760.0 || stats["requests"] != 4760.0 || stats["resources_discovered"] != 0.0 {
		t.Fatalf("the fixture's statistics %v, want every one of 4,760 answers a 403 and none kept", stats)
	}
	if got, want := observe(t, workWithResults(t, results)), (job.Answers{Total: 4760, Blocked: 4760, Requests: 4760}); got != want {
		t.Errorf("Observe = %+v, want %+v", got, want)
	}
	configuration, _, _ := strings.Cut(results, "\n")
	if got, want := observe(t, workWithResults(t, configuration+"\n")), (job.Answers{}); got != want {
		t.Errorf("Observe of the run stopped before its statistics = %+v, want %+v", got, want)
	}
}

// Counted from the statistics, a request that got no answer, a timeout or a
// refused connection, is no answer but an unanswered request, and a 429 or a
// 503 is blocked as a 403 is.
func TestObserveCountsFromTheStatisticsWhenNothingWasKept(t *testing.T) {
	results := `{"type":"configuration","headers":{}}` + "\n" +
		`{"type":"statistics","requests":100,"errors":10,"timeouts":4,"status_200s":20,"status_403s":50,"status_429s":5,"status_503s":5,"wildcards_filtered":90}` + "\n"
	if got, want := observe(t, workWithResults(t, results)), (job.Answers{Total: 90, Blocked: 60, Requests: 100, Unanswered: 10}); got != want {
		t.Errorf("Observe = %+v, want %+v", got, want)
	}
	bad := `{"type":"statistics","requests":"many"}` + "\n"
	if seen, err := feroxbuster.New().Observe(t.Context(), testJob(job.Safe, "https://site.example/"), workWithResults(t, bad)); err == nil {
		t.Errorf("Observe = %+v, nil for statistics it cannot read", seen)
	}
}

// A finished run's statistics count every request it made, and as unanswered
// those that got no answer at all, a timeout or a refused connection, as a
// site that stopped answering or an egress that died leaves. Here the run got
// the start URL's answer, then 1,164 of its 1,200 requests were refused. Both
// counts come from the statistics whether the run kept answers or not, and
// a run the runner stopped, which writes no statistics, counts neither.
func TestObserveCountsTheRequestsThatGotNoAnswer(t *testing.T) {
	start := response(t, "https://site.example/", 200, nil)
	stats := `{"type":"statistics","requests":1200,"errors":1164,"connection_errors":1164,"status_200s":1,"status_404s":35}` + "\n"
	for name, c := range map[string]struct {
		results string
		want    job.Answers
	}{
		"the start URL kept":     {start + stats, job.Answers{Total: 1, Requests: 1200, Unanswered: 1164}},
		"nothing kept":           {stats, job.Answers{Total: 36, Requests: 1200, Unanswered: 1164}},
		"stopped, no statistics": {start, job.Answers{Total: 1}},
	} {
		if got := observe(t, workWithResults(t, c.results)); got != c.want {
			t.Errorf("%s: Observe = %+v, want %+v", name, got, c.want)
		}
	}
}

// T12, live: feroxbuster whose route is dead before its first request exits
// 0 at once, printing "Could not connect to any target provided" on stderr,
// and its results hold its configuration and statistics alone. The fixture is
// that run of the 0.3.0 image through a proxy nothing listens on: 1 request,
// 1 error. A finished run that sent requests and got no answer to any reached
// nothing of the site, so Findings fails it, whatever the count, and the
// runner then ends the run failed (TestRunnerFindingsError in the runner),
// whose findings a comparison never takes as fixed. Its counts still go on the
// status.
func TestFindingsFailARunThatGotNoAnswer(t *testing.T) {
	dead := fixture(t, "route_dead_at_start.jsonl")
	if stats := statistics(t, dead); stats["requests"] != 1.0 || stats["errors"] != 1.0 {
		t.Fatalf("the fixture's statistics %v, want 1 request, 1 error", stats)
	}
	allLost := `{"type":"statistics","requests":4751,"errors":4751,"timeouts":4751}` + "\n"
	for name, results := range map[string]string{"dead at the start": dead, "every request timed out": allLost} {
		found, err := feroxbuster.New().Findings(t.Context(), testJob(job.Safe, "https://site.example/"), workWithResults(t, results))
		if err == nil || err.Error() != "feroxbuster got no answer from the site" || len(found) != 0 {
			t.Errorf("%s: Findings = %+v, %v, want no findings and the error that it got no answer", name, found, err)
		}
	}
	if got, want := observe(t, workWithResults(t, dead)), (job.Answers{Requests: 1, Unanswered: 1}); got != want {
		t.Errorf("Observe = %+v, want %+v", got, want)
	}
}

// R21, by hand on the 0.3.0 images: feroxbuster through a live egress to an
// http:// site whose host refuses every connection on port 80. Egress answers
// each plain-HTTP request with its own 502, which is an answer, so the run
// ends with every request answered and no error: 4,760 requests, 0 errors,
// 4,760 server errors, each filtered as the wildcard its probes learned. No
// rule of the adapter's can tell the site was down, and none guesses from a
// 502. Egress logs the start URL's host and port as unreachable instead,
// which sets the scan's coverage warning, and the findings view then lists
// what the scan no longer found under its caveat
// (scan.TestFindingsViewCarriesTheCoverageWarning).
func TestAnHTTPSiteDownBehindEgressReadsAsAnswered(t *testing.T) {
	results := fixture(t, "http_site_down_behind_egress.jsonl")
	if stats := statistics(t, results); stats["requests"] != 4760.0 || stats["errors"] != 0.0 || stats["server_errors"] != 4760.0 {
		t.Fatalf("the fixture's statistics %v, want 4,760 requests, every one egress's 5xx", stats)
	}
	work := workWithResults(t, results)
	if found, err := feroxbuster.New().Findings(t.Context(), testJob(job.Safe, "http://deadsite/"), work); err != nil || len(found) != 0 {
		t.Errorf("Findings = %+v, %v, want no findings and no error", found, err)
	}
	if got, want := observe(t, work), (job.Answers{Total: 4760, Requests: 4760}); got != want {
		t.Errorf("Observe = %+v, want %+v", got, want)
	}
}

// A run that got some answers, however few, is no run that reached nothing:
// its findings and counts stay as they were, and the server's share rule
// judges its unanswered requests. So does a run that made no request, and a
// stopped run, which writes no statistics.
func TestFindingsKeepARunThatGotSomeAnswers(t *testing.T) {
	for name, results := range map[string]string{
		"10 answers of 30 requests": `{"type":"statistics","requests":30,"errors":20,"status_404s":10}` + "\n",
		"the start URL kept, every other request lost": response(t, "https://site.example/", 200, nil) +
			`{"type":"statistics","requests":30,"errors":29}` + "\n",
		"no request":             `{"type":"statistics","requests":0,"errors":0}` + "\n",
		"stopped, no statistics": `{"type":"configuration","headers":{}}` + "\n",
	} {
		found, err := feroxbuster.New().Findings(t.Context(), testJob(job.Safe, "https://site.example/"), workWithResults(t, results))
		if err != nil || len(found) != 0 {
			t.Errorf("%s: Findings = %+v, %v, want no findings and no error", name, found, err)
		}
	}
}

// Carried risk 2: the fixture's site answered as a small site does, a 404
// to each path it lacks, until its 4,600th request, then every request with
// a 403 challenge page, as a WAF that starts blocking in the middle of a
// scan does. feroxbuster learned the 404 when the directory started, so it
// kept each of the 160 challenges after it.
func TestObserveCountsABlockedTail(t *testing.T) {
	if got, want := observe(t, workWithResults(t, fixture(t, "site_blocked_mid_scan.jsonl"))), (job.Answers{Total: 165, Blocked: 160, Requests: 4760}); got != want {
		t.Errorf("Observe = %+v, want %+v", got, want)
	}
}

// The blocked tail of the same fixture is no discovery: 160 locations, or
// thousands on a real site, of paths the WAF refused whatever they were.
// What the run found before the block stays.
func TestFindingsLeaveOutABlockedTail(t *testing.T) {
	byRule := locations(findings(t, fixture(t, "site_blocked_mid_scan.jsonl")))
	want := map[string][]string{
		"discovered-path": {"http://site:8080/index.html", "http://site:8080/login", "http://site:8080/robots.txt"},
		"sensitive-file":  {"http://site:8080/web.config"},
	}
	if !maps.EqualFunc(byRule, want, slices.Equal) {
		t.Errorf("findings at %q, want %q", byRule, want)
	}
}

// A block is a run of at least 50 answers in a row that are each a 403, a
// 429 or a 503. A shorter run stays discoveries, as do refusals that answers
// of another status break up.
func TestFindingsKeepAShortRunOfRefusals(t *testing.T) {
	// run returns n refusals in a row, a 429 and a 503 each fifth and a 403
	// else.
	run := func(prefix string, n int) (lines string, refused []string) {
		var b strings.Builder
		for i := range n {
			u := "https://site.example/" + prefix + strconv.Itoa(i)
			status := 403
			switch i % 5 {
			case 3:
				status = 503
			case 4:
				status = 429
			default:
				refused = append(refused, u)
			}
			b.WriteString(response(t, u, status, nil))
		}
		return b.String(), refused
	}
	first, last := response(t, "https://site.example/first", 200, nil), response(t, "https://site.example/last", 200, nil)
	short, shortRefused := run("short", 49)
	long, _ := run("long", 50)
	a, aRefused := run("a", 30)
	b, bRefused := run("b", 30)
	for name, tc := range map[string]struct {
		results string
		want    []string
	}{
		"49 in a row":            {first + short + last, slices.Concat([]string{"https://site.example/first"}, shortRefused, []string{"https://site.example/last"})},
		"50 in a row":            {first + long + last, []string{"https://site.example/first", "https://site.example/last"}},
		"50 in a row at the end": {first + long, []string{"https://site.example/first"}},
		"60 with a 200 between":  {a + first + b, slices.Concat(aRefused, []string{"https://site.example/first"}, bRefused)},
	} {
		t.Run(name, func(t *testing.T) {
			if got := locations(findings(t, tc.results))["discovered-path"]; !slices.Equal(got, tc.want) {
				t.Errorf("discovered %q, want %q", got, tc.want)
			}
		})
	}
}

// A run that left no results, or a line Observe cannot read, gives no counts:
// either is an error, and the status then carries no answers, never a run
// that got none.
func TestObserveWithoutResultsIsAnError(t *testing.T) {
	if seen, err := feroxbuster.New().Observe(t.Context(), testJob(job.Safe, "https://site.example/"), t.TempDir()); err == nil {
		t.Errorf("Observe = %+v, nil for a run that left no results", seen)
	}
	good := response(t, "https://site.example/good", 200, nil)
	for name, line := range map[string]string{
		"not JSON":      "{\"type\":\"response\",\"url\":\n",
		"status a word": response(t, "https://site.example/a", 200, map[string]any{"status": "OK"}),
	} {
		t.Run(name, func(t *testing.T) {
			if seen, err := feroxbuster.New().Observe(t.Context(), testJob(job.Safe, "https://site.example/"), workWithResults(t, good+line+good)); err == nil {
				t.Errorf("Observe = %+v, nil", seen)
			}
		})
	}
}

// pages returns n responses in a row, each to prefix and its number, with
// status and the fields each changes.
func pages(t *testing.T, prefix string, n, status int, fields func(i int) map[string]any) []string {
	t.Helper()
	lines := make([]string, 0, n)
	for i := range n {
		lines = append(lines, response(t, prefix+strconv.Itoa(i), status, fields(i)))
	}
	return lines
}

// A wall is taken on each host alone. Here the answers of a job's two hosts
// are written in turn: 60 refusals on one, which would be runs of one if
// taken together, and 60 pages of their own sizes on the other.
func TestFindingsFindAWallOnEachHost(t *testing.T) {
	walled := pages(t, "https://blocked.example/p", 60, 403, func(int) map[string]any { return nil })
	served := pages(t, "https://open.example/p", 60, 200, func(i int) map[string]any { return map[string]any{"content_length": 100 + i} })
	var b strings.Builder
	for i := range walled {
		b.WriteString(walled[i])
		b.WriteString(served[i])
	}
	results := b.String()
	byRule := locations(findings(t, results))
	if got := byRule["discovered-path"]; len(got) != 60 || slices.ContainsFunc(got, func(u string) bool { return strings.Contains(u, "blocked.example") }) {
		t.Errorf("discovered %q, want the 60 pages of open.example alone", got)
	}
	if got, want := observe(t, workWithResults(t, results)), (job.Answers{Total: 120, Blocked: 60}); got != want {
		t.Errorf("Observe = %+v, want %+v", got, want)
	}
}

// A wall served with a 200, as Imperva's, PerimeterX's and other JS
// challenges are, is one page for every word left: 50 or more answers in a
// row of the same status, length and word count. They count as blocked and
// none is a finding. What the run found before the wall stays.
func TestObserveCountsAWallServedWithA200(t *testing.T) {
	before := pages(t, "https://site.example/p", 10, 200, func(i int) map[string]any { return map[string]any{"content_length": 300 + 7*i, "word_count": 20 + i} })
	wall := pages(t, "https://site.example/w", 60, 200, func(int) map[string]any {
		return map[string]any{"content_length": 2048, "word_count": 64}
	})
	results := strings.Join(slices.Concat(before, wall), "")
	got := locations(findings(t, results))["discovered-path"]
	if len(got) != 10 || slices.ContainsFunc(got, func(u string) bool { return strings.HasPrefix(u, "https://site.example/w") }) {
		t.Errorf("discovered %q, want the 10 pages before the wall alone", got)
	}
	if got, want := observe(t, workWithResults(t, results)), (job.Answers{Total: 70, Blocked: 60}); got != want {
		t.Errorf("Observe = %+v, want %+v", got, want)
	}
}

// A site's own pages are no wall: pages of varying size, however many in a
// row, and a redirect page that is the same for every directory, as nginx's
// redirect of a directory to the path with a slash is.
func TestFindingsKeepASitesOwnPages(t *testing.T) {
	for name, lines := range map[string][]string{
		"pages of varying size":  pages(t, "https://site.example/p", 60, 200, func(i int) map[string]any { return map[string]any{"content_length": 500 + i} }),
		"pages of varying words": pages(t, "https://site.example/p", 60, 200, func(i int) map[string]any { return map[string]any{"word_count": 40 + i} }),
		"one redirect page":      pages(t, "https://site.example/p", 60, 301, func(int) map[string]any { return map[string]any{"content_length": 169, "word_count": 11} }),
	} {
		t.Run(name, func(t *testing.T) {
			results := strings.Join(lines, "")
			if got := locations(findings(t, results))["discovered-path"]; len(got) != 60 {
				t.Errorf("discovered %d paths, want all 60", len(got))
			}
			if got, want := observe(t, workWithResults(t, results)), (job.Answers{Total: 60}); got != want {
				t.Errorf("Observe = %+v, want %+v", got, want)
			}
		})
	}
}
