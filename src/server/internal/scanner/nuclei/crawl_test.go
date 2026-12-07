package nuclei_test

import (
	"encoding/json"
	"errors"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"outrider/internal/scanner/job"
	"outrider/internal/scanner/nuclei"
	"outrider/internal/scanner/runner"
)

// crawlStep returns katana's crawl, the first of the steps of j, an Attack
// job.
func crawlStep(t *testing.T, j job.Job) runner.Step {
	t.Helper()
	steps, err := nuclei.New().Steps(j)
	if err != nil {
		t.Fatalf("Steps: %v", err)
	}
	if steps[0].Name != "katana" {
		t.Fatalf("the job's first step is %s, not katana's crawl", steps[0].Name)
	}
	return steps[0]
}

// crawl returns the katana run the crawl step returns for j when its
// deadline is left away, and the work directory it prepared.
func crawl(t *testing.T, j job.Job, left time.Duration) (cmd *exec.Cmd, work string) {
	t.Helper()
	work = t.TempDir()
	cmd, err := crawlStep(t, j).Command(t.Context(), work, time.Now().Add(left))
	if err != nil {
		t.Fatalf("the crawl step's Command: %v", err)
	}
	if cmd == nil {
		t.Fatal("the crawl step has no command")
	}
	if cmd.Args[0] != "katana" || cmd.Dir != work {
		t.Fatalf("command %q in %q, want katana in the work directory %q", cmd.Args[0], cmd.Dir, work)
	}
	return cmd, work
}

// lastEnv returns the value of key that env gives a process, the last one
// it sets, as exec.Cmd takes it.
func lastEnv(env []string, key string) string {
	value := ""
	for _, kv := range env {
		if v, ok := strings.CutPrefix(kv, key+"="); ok {
			value = v
		}
	}
	return value
}

// The indexes of an Attack job's key check and fuzzing among its steps.
const (
	keysStep = 1
	dastStep = 2
)

// A Safe job runs nuclei alone: katana's headless crawl clicks every
// <input type="submit">, which submits its form, and its standard engine
// sends htmx's POST, PUT and PATCH requests and probes the proxy for Burp
// Suite. The key check and the fuzzing read the crawl, so they run at Attack
// alone too.
func TestStepsSafe(t *testing.T) {
	j := testJob(job.Safe, "https://site.example/")
	j.Headers = fixtureSession
	steps, err := nuclei.New().Steps(j)
	if err != nil {
		t.Fatalf("Steps: %v", err)
	}
	if len(steps) != 1 || steps[0].Name != "nuclei" || steps[0].Phase != "scanning the start URLs" || steps[0].Share != 1 {
		t.Fatalf("steps = %+v, want nuclei alone, scanning the start URLs with a share of 1", steps)
	}
	wantCommandsRun(t, j, steps[0])
	wantPhaseKept(t, steps[0])
}

// wantPhaseKept fails t unless the progress s, a step of nuclei's own run,
// reads from nuclei's statistics keeps its phase in front, so the job's
// phase still says which run it is once the first statistics line shows.
func wantPhaseKept(t *testing.T, s runner.Step) {
	t.Helper()
	stats := `{"percent":"34","total":"18287"}`
	if got, want := s.Progress(stats), s.Phase+": 34% of 18287 requests"; got != want {
		t.Errorf("Progress(%q) = %q, want %q", stats, got, want)
	}
	if got := s.Progress("[INF] Templates loaded"); got != "" {
		t.Errorf("Progress of a log line = %q, want none", got)
	}
}

// An Attack job crawls the site with katana on a fifth of its time, checks
// the crawled pages for keys on a tenth of what is left, fuzzes the crawled
// parameters on a quarter of what is left then, and runs nuclei's templates
// over the start URLs to the deadline, last, so they get the fuzzing's time
// when the crawl found nothing to fuzz. Each step of nuclei has a phase of
// its own, which its errors name. None is a crawl to the runner: katana's own
// crawl duration ends its crawl before its share, and a crawl the runner
// stops there times the job out, as any other step does.
func TestStepsAttack(t *testing.T) {
	j := testJob(job.Attack, "https://site.example/")
	j.Headers = fixtureSession
	steps, err := nuclei.New().Steps(j)
	if err != nil {
		t.Fatalf("Steps: %v", err)
	}
	type step struct {
		name, phase string
		share       float64
	}
	want := []step{
		{"katana", "crawling", 0.2},
		{"nuclei", "checking crawled pages for keys", 0.1},
		{"nuclei", "fuzzing crawled parameters", 0.25},
		{"nuclei", "scanning the start URLs", 1},
	}
	got := make([]step, 0, len(steps))
	for _, s := range steps {
		got = append(got, step{s.Name, s.Phase, s.Share})
	}
	if !slices.Equal(got, want) {
		t.Fatalf("steps %+v, want %+v", got, want)
	}
	wantCommandsRun(t, j, steps[3])
	wantPhaseKept(t, steps[3])
}

// wantCommandsRun fails t unless s, a step of j, runs the nuclei run Command
// returns for j.
func wantCommandsRun(t *testing.T, j job.Job, s runner.Step) {
	t.Helper()
	work := t.TempDir()
	cmd, err := s.Command(t.Context(), work, j.Deadline)
	if err != nil {
		t.Fatalf("nuclei's step: %v", err)
	}
	want, err := nuclei.New().Command(t.Context(), j, work)
	if err != nil {
		t.Fatalf("Command: %v", err)
	}
	if cmd.Path != want.Path || !slices.Equal(cmd.Args, want.Args) || cmd.Dir != want.Dir || !slices.Equal(cmd.Env, want.Env) {
		t.Fatalf("nuclei's step runs %q %q in %q, want Command's %q %q in %q", cmd.Path, cmd.Args, cmd.Dir, want.Path, want.Args, want.Dir)
	}
}

func TestCrawlCommand(t *testing.T) {
	cmd, work := crawl(t, testJob(job.Attack, "https://site.example/", "http://site.example:8080/login?next=/"), 10*time.Minute)
	args := cmd.Args[1:]
	// Headless in the image's Chromium, every request through egress, one
	// start URL at a time, the start URL's host alone, endpoints in scripts
	// and XHRs, each form filled in and submitted, each request and its
	// response written as JSON without a header, a raw message or a body, no
	// update check and no colour.
	wantArgs(t, args, map[string]string{
		"-list":               filepath.Join(work, "targets.txt"),
		"-system-chrome-path": "/usr/bin/chromium",
		"-proxy":              proxy,
		"-rl":                 "20",
		"-c":                  "1",
		"-p":                  "1",
		"-fs":                 "fqdn",
		"-o":                  filepath.Join(work, "katana.jsonl"),
		"-eof":                "headers",
	}, "-headless", "-no-sandbox", "-jc", "-xhr", "-aff", "-jsonl", "-or", "-ob", "-duc", "-silent", "-nc")
	targets, err := os.ReadFile(filepath.Join(work, "targets.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if want := "https://site.example/\nhttp://site.example:8080/login?next=/\n"; string(targets) != want {
		t.Errorf("targets.txt = %q, want %q", targets, want)
	}
	// The knowledge base stays off.
	for _, flag := range []string{
		"-kb", "-knowledge-base", "-kb-secrets", "-kb-validate-secrets", "-kb-endpoints", "-H",
	} {
		if slices.Contains(args, flag) {
			t.Errorf("args %q hold %s", args, flag)
		}
	}
	// katana's config and its Chromium's profile go in the work directory,
	// which the runner removes, and never in the container's /tmp.
	home := filepath.Join(work, "katana")
	for _, key := range []string{"HOME", "TMPDIR"} {
		if got := lastEnv(cmd.Env, key); got != home {
			t.Errorf("%s = %q, want %q", key, got, home)
		}
	}
	if info, err := os.Stat(home); err != nil || !info.IsDir() {
		t.Errorf("the crawl's home %s is not a directory: %v", home, err)
	}
	// The image's patched katana appends each of its added deadlines that
	// fires to a file in the work directory, which the step's Short reads.
	if got, want := lastEnv(cmd.Env, "OUTRIDER_DEADLINE_LOG"), filepath.Join(work, "katana-deadlines.txt"); got != want {
		t.Errorf("OUTRIDER_DEADLINE_LOG = %q, want %q", got, want)
	}
}

// katana stops crawling 30 s before the step's deadline, so it closes its
// browser and writes its output before the runner stops it. It holds each
// start URL's crawl to -ct and crawls them one after another, so the start
// URLs share that time, in whole seconds and never 0, which katana reads as
// no limit.
func TestCrawlDurationIsSharedByTheStartURLs(t *testing.T) {
	for _, c := range []struct {
		urls     int
		left     time.Duration
		min, max int
	}{
		{urls: 1, left: 10 * time.Minute, min: 565, max: 570},
		{urls: 2, left: 10 * time.Minute, min: 280, max: 285},
		{urls: 20, left: 61 * time.Second, min: 1, max: 1},
		{urls: 40, left: 61 * time.Second, min: 1, max: 1},
	} {
		urls := make([]string, 0, c.urls)
		for i := range c.urls {
			urls = append(urls, "https://site.example/"+strconv.Itoa(i))
		}
		cmd, _ := crawl(t, testJob(job.Attack, urls...), c.left)
		ct := valuesOf(cmd.Args, "-ct")
		if len(ct) != 1 {
			t.Fatalf("args %q give -ct %q, want one", cmd.Args, ct)
		}
		seconds, err := strconv.Atoi(strings.TrimSuffix(ct[0], "s"))
		if !strings.HasSuffix(ct[0], "s") || err != nil || seconds < c.min || seconds > c.max {
			t.Errorf("%d start URLs with %v left get -ct %s, want %d to %d seconds", c.urls, c.left, ct[0], c.min, c.max)
		}
	}
}

// chromiumSwitches returns the switches katana 1.9.0 hands Chromium for the
// -ho values in args. goflags splits each value at every comma no backslash
// escapes and drops the escape, and katana adds a piece without an = to the
// switch before it, after a comma (ParseHeadlessOptionalArguments in its
// pkg/types/options.go). A later value of one switch replaces an earlier one.
func chromiumSwitches(args []string) map[string]string {
	switches := map[string]string{}
	last := ""
	for _, value := range valuesOf(args, "-ho") {
		for piece := range strings.SplitSeq(strings.ReplaceAll(value, `\,`, "\x00"), ",") {
			piece = strings.ReplaceAll(piece, "\x00", ",")
			if strings.TrimSpace(piece) == "" {
				continue
			}
			name, v, ok := strings.Cut(piece, "=")
			name, v = strings.TrimSpace(name), strings.TrimSpace(v)
			switch {
			case ok && name != "" && v != "":
				switches[name], last = v, name
			case !ok && !strings.HasPrefix(piece, "--"):
				switches[last] += "," + piece
			case !ok:
				switches[piece] = ""
			}
		}
	}
	return switches
}

// katana's Chromium gets one hardened configuration, whichever egress the
// job leaves through. Every name but the job's proxy's fails inside Chromium
// before any lookup (^NOTFOUND), so Chromium looks up no name itself and
// resolves its proxy alone. Its own seven Google hosts go direct and fail with
// the rest. Its pages see en-US, and WebRTC sends nothing a proxy does not
// carry. katana splits a -ho value at its commas, so the rules escape theirs
// and reach Chromium as one switch, and each list is one switch, never a
// second that replaces the first. The crawl runs incognito, with katana's
// profile in its home in the work directory (TestCrawlCommand).
func TestKatanaStepHardensItsChromium(t *testing.T) {
	bypass := strings.Join([]string{
		"<-loopback>",
		"clients2.google.com",
		"accounts.google.com",
		"android.clients.google.com",
		"content-autofill.googleapis.com",
		"optimizationguide-pa.googleapis.com",
		"www.google.com",
		"connectivitycheck.gstatic.com",
	}, ";")
	for _, egress := range []string{"outrider-egress", "outrider-egress-tor"} {
		t.Run(egress, func(t *testing.T) {
			j := testJob(job.Attack, "https://site.example/")
			j.Proxy = "http://" + egress + ":3128"
			cmd, _ := crawl(t, j, 10*time.Minute)
			args := cmd.Args[1:]
			want := map[string]string{
				"proxy-bypass-list":               bypass,
				"host-resolver-rules":             "MAP * ^NOTFOUND , EXCLUDE " + egress,
				"lang":                            "en-US",
				"accept-lang":                     "en-US",
				"force-webrtc-ip-handling-policy": "disable_non_proxied_udp",
			}
			if got := chromiumSwitches(args); !maps.Equal(got, want) {
				t.Errorf("Chromium gets %q, want %q", got, want)
			}
			for _, name := range []string{"proxy-bypass-list", "host-resolver-rules"} {
				n := 0
				for _, value := range valuesOf(args, "-ho") {
					if strings.HasPrefix(value, name+"=") {
						n++
					}
				}
				if n != 1 {
					t.Errorf("-ho %q sets %s %d times, want once", valuesOf(args, "-ho"), name, n)
				}
			}
			for _, flag := range []string{"-no-incognito", "-noi", "-chrome-data-dir", "-cdd"} {
				if slices.Contains(args, flag) {
					t.Errorf("args %q hold %s", args, flag)
				}
			}
		})
	}
}

func TestCrawlCommandPassesTheSession(t *testing.T) {
	j := testJob(job.Attack, "https://site.example/")
	j.Headers = job.Headers{
		{Name: "Cookie", Value: "session=s3cr3t; theme=dark"},
		{Name: "X-Api-Token", Value: `t0k"en,with\,commas<&>`},
	}
	cmd, _ := crawl(t, j, 10*time.Minute)
	// katana takes each -H whole, commas, quotes and backslashes included,
	// so each value goes as it stands.
	want := []string{"Cookie: session=s3cr3t; theme=dark", `X-Api-Token: t0k"en,with\,commas<&>`}
	if got := valuesOf(cmd.Args, "-H"); !slices.Equal(got, want) {
		t.Errorf("-H %q, want %q", got, want)
	}
}

// A session job's crawl stays in the browser, never follows a link to a path
// job.LogoutPath matches, and fills in no form: katana 1.9.0 checks no form's
// action against -cos, and with -aff it submitted the test target's logout
// form, session and all. katana splits a -cos value at its commas, so the
// pattern holds none. A job without a session crawls as before, every link
// followed and every form filled in.
func TestCrawlCommandWithASessionKeepsOffLogout(t *testing.T) {
	j := testJob(job.Attack, "https://site.example/")
	without, _ := crawl(t, j, 10*time.Minute)
	j.Headers = fixtureSession
	with, _ := crawl(t, j, 10*time.Minute)
	for _, c := range []struct {
		name        string
		args        []string
		has, hasNot []string
		cos         []string
	}{
		{"without a session", without.Args, []string{"-headless", "-aff"}, []string{"-cos", "-H"}, nil},
		{"with a session", with.Args, []string{"-headless", "-cos", "-H"}, []string{"-aff"}, []string{job.LogoutPath.String()}},
	} {
		for _, flag := range c.has {
			if !slices.Contains(c.args, flag) {
				t.Errorf("%s, args %q lack %s", c.name, c.args, flag)
			}
		}
		for _, flag := range c.hasNot {
			if slices.Contains(c.args, flag) {
				t.Errorf("%s, args %q hold %s", c.name, c.args, flag)
			}
		}
		if got := valuesOf(c.args, "-cos"); !slices.Equal(got, c.cos) {
			t.Errorf("%s, -cos %q, want %q", c.name, got, c.cos)
		}
	}
	if strings.Contains(job.LogoutPath.String(), ",") {
		t.Errorf("katana would split the pattern %q at its comma", job.LogoutPath)
	}
}

// katana writes each link it finds whether its crawl may follow it or not, so
// the key check and the fuzzing of a session job leave out every crawled URL
// whose path and query job.LogoutPath matches, its percent-encoded spelling
// included. The path and the query are decoded apart, so a query that does
// not decode leaves a decoded logout path a match, and the query one
// &-separated piece at a time, so a bad escape in one parameter leaves a
// logout value in another a match. A job without a session takes them but
// the last, whose path and parameter names, of which url.Query reads action
// alone, are the earlier index.php's.
func TestCrawledLogoutLeftOutWithASession(t *testing.T) {
	crawled := crawlLine(t, "GET", "https://site.example/a?x=1") +
		crawlLine(t, "GET", "https://site.example/logout?next=/") +
		crawlLine(t, "GET", "https://site.example/%6Cogout") +
		crawlLine(t, "GET", "https://site.example/Account/LogOff.aspx") +
		crawlLine(t, "GET", "https://site.example/index.php?action=log%6Fut") +
		crawlLine(t, "GET", "https://site.example/sign%2Dout?q=%zz") +
		crawlLine(t, "GET", "https://site.example/index.php?action=log%6Fut&x=%zz")
	lists := map[int]string{keysStep: "keys.txt", dastStep: "dast.txt"}
	for _, c := range []struct {
		session bool
		want    map[int][]string
	}{
		{true, map[int][]string{
			keysStep: {"https://site.example/a?x=1"},
			dastStep: {"https://site.example/a?x=1"},
		}},
		{false, map[int][]string{
			keysStep: {
				"https://site.example/%6Cogout", "https://site.example/a?x=1",
				"https://site.example/index.php?action=log%6Fut", "https://site.example/logout?next=/",
				"https://site.example/sign%2Dout?q=%zz", "https://site.example/Account/LogOff.aspx",
			},
			dastStep: {
				"https://site.example/a?x=1", "https://site.example/index.php?action=log%6Fut",
				"https://site.example/logout?next=/", "https://site.example/sign%2Dout?q=%zz",
			},
		}},
	} {
		j := testJob(job.Attack, "https://site.example/")
		if c.session {
			j.Headers = fixtureSession
		}
		for index, want := range c.want {
			_, work, err := stepCommand(t, j, index, crawled)
			if err != nil {
				t.Fatalf("step %d's Command: %v", index, err)
			}
			if got := listed(t, work, lists[index]); !slices.Equal(got, want) {
				t.Errorf("with a session %v, %s = %q, want %q", c.session, lists[index], got, want)
			}
		}
	}
}

// A crawl left under a minute would end before Chromium found anything, so
// the step is skipped and nuclei gets the time.
func TestCrawlSkippedUnderAMinute(t *testing.T) {
	work := t.TempDir()
	cmd, err := crawlStep(t, testJob(job.Attack, "https://site.example/")).Command(t.Context(), work, time.Now().Add(50*time.Second))
	if cmd != nil || err != nil {
		t.Fatalf("Command = %v, %v, want no command", cmd, err)
	}
	if entries, err := os.ReadDir(work); err != nil || len(entries) != 0 {
		t.Errorf("the skipped step left %v, %v in the work directory", entries, err)
	}
}

func TestCrawlCommandRefusesABadJob(t *testing.T) {
	for name, change := range map[string]func(*job.Job){
		"no URL":    func(j *job.Job) { j.URLs = nil },
		"no rate":   func(j *job.Job) { j.Rate.RequestsPerSecond = 0 },
		"bad proxy": func(j *job.Job) { j.Proxy = "http://a,b:3128" },
	} {
		t.Run(name, func(t *testing.T) {
			j := testJob(job.Attack, "https://site.example/")
			change(&j)
			if _, err := crawlStep(t, j).Command(t.Context(), t.TempDir(), time.Now().Add(10*time.Minute)); err == nil {
				t.Fatal("Command accepted the job")
			}
		})
	}
}

// crawlLine is a line of katana's JSONL for a request of method to endpoint.
func crawlLine(t *testing.T, method, endpoint string) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{"request": map[string]any{"method": method, "endpoint": endpoint}})
	if err != nil {
		t.Fatal(err)
	}
	return string(b) + "\n"
}

// fixture returns the named file of testdata.
func fixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// stepCommand returns what the Command of j's step at index returns in a work
// directory that holds crawl as katana's JSONL, or no crawl when it is
// empty, and the work directory.
func stepCommand(t *testing.T, j job.Job, index int, crawl string) (*exec.Cmd, string, error) {
	t.Helper()
	work := t.TempDir()
	if crawl != "" {
		if err := os.WriteFile(filepath.Join(work, "katana.jsonl"), []byte(crawl), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	steps, err := nuclei.New().Steps(j)
	if err != nil || index >= len(steps) {
		t.Fatalf("Steps = %d steps, %v, want step %d", len(steps), err, index)
	}
	cmd, err := steps[index].Command(t.Context(), work, time.Now().Add(10*time.Minute))
	return cmd, work, err
}

// listed returns the lines of the named list in work.
func listed(t *testing.T, work, name string) []string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(work, name))
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
}

// The key check runs nuclei's key templates over the pages and scripts the
// crawl found, through egress at the job's rate with its session, and writes
// each finding as JSON without the requests and responses.
func TestKeysStepFetchesTheCrawledPages(t *testing.T) {
	j := testJob(job.Attack, "https://testtarget/")
	j.Headers = fixtureSession
	cmd, work, err := stepCommand(t, j, keysStep, fixture(t, "testtarget_attack_katana.jsonl"))
	if err != nil || cmd == nil {
		t.Fatalf("the key check's Command = %v, %v, want a command", cmd, err)
	}
	if cmd.Args[0] != "nuclei" || cmd.Dir != work {
		t.Fatalf("command %q in %q, want nuclei in the work directory", cmd.Args[0], cmd.Dir)
	}
	wantArgs(t, cmd.Args[1:], map[string]string{
		"-l":  filepath.Join(work, "keys.txt"),
		"-t":  "/templates/http/exposures/tokens",
		"-p":  proxy,
		"-rl": "20",
		"-c":  "4",
		"-bs": "1",
		"-pc": "1",
		"-o":  filepath.Join(work, "keys.jsonl"),
		"-rd": "Cookie,X-Outrider-Probe",
	}, "-pi", "-j", "-or", "-duc", "-nc")
	// No key template asks interactsh for anything, and an Attack job's
	// traffic may go through Tor, so the check sends its URLs and nothing else.
	if !slices.Contains(cmd.Args, "-ni") {
		t.Errorf("args %q leave the out-of-band client on", cmd.Args)
	}
	if got := valuesOf(cmd.Args, "-H"); len(got) != len(fixtureSession) {
		t.Errorf("-H %q, want the session", got)
	}
	if !slices.Contains(cmd.Env, "DISABLE_STDOUT=true") {
		t.Errorf("env %q lets nuclei print its findings", cmd.Env)
	}
	// The target's pages and its bundle, once a path, on the start URL's own
	// origin: not the third-party stylesheet, the forms' posts or the
	// relative URL katana wrote for the filled-in search. The bundle comes
	// first, then the shallowest paths, then the URL's text. The search
	// form's own request, whose empty q comes first by text, stands for its
	// path.
	want := []string{
		"https://testtarget/static/app.js",
		"https://testtarget/",
		"https://testtarget/account",
		"https://testtarget/contact",
		"https://testtarget/search?q=",
		"https://testtarget/api/js-only?n=0",
	}
	if got := listed(t, work, "keys.txt"); !slices.Equal(got, want) {
		t.Errorf("keys.txt = %q, want %q", got, want)
	}
}

// The pinned key templates send about 34 requests a URL, so the key check
// takes at most 100 URLs, one on each path, all GETs on a start URL's own
// scheme, host and port, without their fragments. None is a script and
// every path is as shallow, so the first 100 paths by their text, each with
// its first URL by its text.
func TestKeysTargetsDedupedAndCapped(t *testing.T) {
	var crawl strings.Builder
	for i := range 300 {
		n := strconv.Itoa(i)
		crawl.WriteString(crawlLine(t, "GET", "https://site.example/p"+n+"?v=1#top"))
		crawl.WriteString(crawlLine(t, "GET", "https://site.example/p"+n+"?v=2"))
		crawl.WriteString(crawlLine(t, "POST", "https://site.example/send"+n))
		crawl.WriteString(crawlLine(t, "GET", "https://other.example/p"+n))
		crawl.WriteString(crawlLine(t, "GET", "https://site.example:8443/p"+n))
		crawl.WriteString(crawlLine(t, "GET", "http://site.example/p"+n))
	}
	_, work, err := stepCommand(t, testJob(job.Attack, "https://site.example/"), keysStep, crawl.String())
	if err != nil {
		t.Fatalf("the key check's Command: %v", err)
	}
	want := make([]string, 0, 300)
	for i := range 300 {
		want = append(want, "https://site.example/p"+strconv.Itoa(i)+"?v=1")
	}
	slices.Sort(want)
	if got := listed(t, work, "keys.txt"); !slices.Equal(got, want[:100]) {
		t.Fatalf("keys.txt = %q, want %q", got, want[:100])
	}
}

// The fuzzing runs nuclei's DAST templates over the crawled URLs that carry
// a query, through egress at the job's rate with its session, out-of-band
// checks included, as an Attack job runs them.
func TestDASTStepFuzzesTheCrawledParameters(t *testing.T) {
	j := testJob(job.Attack, "https://testtarget/")
	j.Headers = fixtureSession
	cmd, work, err := stepCommand(t, j, dastStep, fixture(t, "testtarget_attack_katana.jsonl"))
	if err != nil || cmd == nil {
		t.Fatalf("the fuzzing's Command = %v, %v, want a command", cmd, err)
	}
	args := cmd.Args[1:]
	wantArgs(t, args, map[string]string{
		"-l":     filepath.Join(work, "dast.txt"),
		"-t":     "/templates",
		"-pt":    "http",
		"-etags": "dos",
		"-p":     proxy,
		"-rl":    "20",
		"-c":     "4",
		"-bs":    "1",
		"-pc":    "1",
		"-o":     filepath.Join(work, "dast.jsonl"),
		"-si":    "5",
		"-rd":    "Cookie,X-Outrider-Probe",
	}, "-dast", "-pi", "-j", "-or", "-sj", "-duc", "-nc")
	if slices.Contains(args, "-ni") {
		t.Errorf("args %q turn the out-of-band checks off", args)
	}
	// Its progress keeps the step's phase in front, so the job's phase
	// still says the fuzzing runs.
	steps, err := nuclei.New().Steps(j)
	if err != nil {
		t.Fatal(err)
	}
	stats := `{"percent":"34","total":"18287"}`
	if got, want := steps[dastStep].Progress(stats), "fuzzing crawled parameters: 34% of 18287 requests"; got != want {
		t.Errorf("Progress(%q) = %q, want %q", stats, got, want)
	}
	if got := steps[dastStep].Progress("[INF] Templates loaded"); got != "" {
		t.Errorf("Progress of a log line = %q, want none", got)
	}
	// The search link, kept over the search form's own request to the same
	// path with the same parameter, whose q is empty, and one of the
	// bundle's ten requests to a deeper path with one parameter.
	want := []string{"https://testtarget/search?q=test", "https://testtarget/api/js-only?n=0"}
	if got := listed(t, work, "dast.txt"); !slices.Equal(got, want) {
		t.Errorf("dast.txt = %q, want %q", got, want)
	}
}

// 300 parameterized URLs give at most 100 to fuzz, one per path and set of
// parameter names, none without a query, none a POST and none off a start
// URL's own scheme, host and port.
func TestDASTTargetsDedupedAndCapped(t *testing.T) {
	var crawl strings.Builder
	for i := range 150 {
		path := "/p" + strconv.Itoa(i)
		crawl.WriteString(crawlLine(t, "GET", "https://site.example"+path+"?a=1"))
		crawl.WriteString(crawlLine(t, "GET", "https://site.example"+path+"?a=2"))
		crawl.WriteString(crawlLine(t, "GET", "https://site.example"+path+"?b=1&a=2"))
		crawl.WriteString(crawlLine(t, "GET", "https://site.example"+path))
		crawl.WriteString(crawlLine(t, "POST", "https://site.example"+path+"?c=1"))
		crawl.WriteString(crawlLine(t, "GET", "https://other.example"+path+"?a=1"))
		crawl.WriteString(crawlLine(t, "GET", "https://site.example:8443"+path+"?a=1"))
	}
	_, work, err := stepCommand(t, testJob(job.Attack, "https://site.example/"), dastStep, crawl.String())
	if err != nil {
		t.Fatalf("the fuzzing's Command: %v", err)
	}
	// Every path is as shallow, so the URLs with two parameters come first,
	// in the order of their text.
	want := make([]string, 0, 150)
	for i := range 150 {
		want = append(want, "https://site.example/p"+strconv.Itoa(i)+"?b=1&a=2")
	}
	slices.Sort(want)
	if got := listed(t, work, "dast.txt"); !slices.Equal(got, want[:100]) {
		t.Fatalf("dast.txt = %q, want %q", got, want[:100])
	}
}

// The key check and the fuzzing rank their URLs by what each URL is, never
// by where the crawl wrote it, so a crawl that finds the same URLs in
// another order, as a browser's crawl of an unchanged site may, gives them
// the same ones, past the cap included.
func TestCrawledTargetsDoNotDependOnTheCrawlsOrder(t *testing.T) {
	lines := make([]string, 0, 600)
	for i := range 200 {
		n := strconv.Itoa(i)
		lines = append(lines,
			crawlLine(t, "GET", "https://site.example/k"+n+"?v=2"),
			crawlLine(t, "GET", "https://site.example/k"+n+"?v=1"),
			crawlLine(t, "GET", "https://site.example/f"+n+"?a="+n),
		)
	}
	reversed := slices.Clone(lines)
	slices.Reverse(reversed)
	for index, list := range map[int]string{keysStep: "keys.txt", dastStep: "dast.txt"} {
		got := make([][]string, 0, 2)
		for _, order := range [][]string{lines, reversed} {
			_, work, err := stepCommand(t, testJob(job.Attack, "https://site.example/"), index, strings.Join(order, ""))
			if err != nil {
				t.Fatalf("%s: Command: %v", list, err)
			}
			got = append(got, listed(t, work, list))
		}
		if len(got[0]) != 100 || !slices.Equal(got[0], got[1]) {
			t.Errorf("%s = %q in crawl order and %q reversed, want the same 100", list, got[0], got[1])
		}
	}
}

// The key check is there for the bundles pages load, so a script deep in a
// large site's crawl comes ahead of a hundred shallow pages, which an order
// by the URL's text alone would keep instead. Of the URLs that fill the cap
// after it, the shallowest come first.
func TestKeyCheckTakesScriptsFirst(t *testing.T) {
	var crawl strings.Builder
	for i := range 150 {
		crawl.WriteString(crawlLine(t, "GET", "https://site.example/2023/"+strconv.Itoa(i)))
		crawl.WriteString(crawlLine(t, "GET", "https://site.example/tag/t"+strconv.Itoa(i)+"/"))
	}
	crawl.WriteString(crawlLine(t, "GET", "https://site.example/wp-content/themes/a/js/app.min.js?ver=6"))
	crawl.WriteString(crawlLine(t, "GET", "https://site.example/about"))
	_, work, err := stepCommand(t, testJob(job.Attack, "https://site.example/"), keysStep, crawl.String())
	if err != nil {
		t.Fatalf("the key check's Command: %v", err)
	}
	got := listed(t, work, "keys.txt")
	if len(got) != 100 || got[0] != "https://site.example/wp-content/themes/a/js/app.min.js?ver=6" || got[1] != "https://site.example/about" {
		t.Fatalf("keys.txt = %q, want the script, then the one-segment /about, of 100", got)
	}
	for _, u := range got[2:] {
		if !strings.HasPrefix(u, "https://site.example/2023/") {
			t.Fatalf("keys.txt holds %q among the two-segment paths, want the /2023/ ones by their text", u)
		}
	}
}

// The fuzzing keeps, of the URLs of one path and set of parameter names, one
// whose values are not empty, whatever order the crawl wrote them in, so the
// search link's search?q=test goes in, not the empty search form's
// search?q=. Shallow paths come first, then more parameters.
func TestDASTPrefersFilledInValues(t *testing.T) {
	lines := []string{
		crawlLine(t, "GET", "https://site.example/search?q="),
		crawlLine(t, "GET", "https://site.example/search?q=test"),
		crawlLine(t, "GET", "https://site.example/a/b?x=1"),
		crawlLine(t, "GET", "https://site.example/list?page=2&sort="),
		crawlLine(t, "GET", "https://site.example/list?page=&sort="),
	}
	want := []string{
		"https://site.example/list?page=2&sort=",
		"https://site.example/search?q=test",
		"https://site.example/a/b?x=1",
	}
	reversed := slices.Clone(lines)
	slices.Reverse(reversed)
	for _, order := range [][]string{lines, reversed} {
		_, work, err := stepCommand(t, testJob(job.Attack, "https://site.example/"), dastStep, strings.Join(order, ""))
		if err != nil {
			t.Fatalf("the fuzzing's Command: %v", err)
		}
		if got := listed(t, work, "dast.txt"); !slices.Equal(got, want) {
			t.Errorf("dast.txt = %q, want %q", got, want)
		}
	}
}

// No crawl, or one that found nothing on the start URL's origin, leaves the
// key check nothing to fetch, and a crawl without a query leaves the fuzzing
// nothing to fuzz. Each step is then skipped and writes nothing.
func TestKeysAndDASTStepsSkippedWithoutTargets(t *testing.T) {
	for name, c := range map[string]struct {
		index int
		crawl string
	}{
		"key check, no crawl":           {keysStep, ""},
		"key check, other hosts alone":  {keysStep, crawlLine(t, "GET", "https://other.example/app.js")},
		"fuzzing, no crawl":             {dastStep, ""},
		"fuzzing, no parameter crawled": {dastStep, crawlLine(t, "GET", "https://site.example/app.js")},
	} {
		t.Run(name, func(t *testing.T) {
			cmd, work, err := stepCommand(t, testJob(job.Attack, "https://site.example/"), c.index, c.crawl)
			if cmd != nil || err != nil {
				t.Fatalf("Command = %v, %v, want no command", cmd, err)
			}
			for _, list := range []string{"keys.txt", "dast.txt"} {
				_, err := os.Stat(filepath.Join(work, list))
				if !errors.Is(err, fs.ErrNotExist) {
					t.Errorf("the skipped step left %s: %v", list, err)
				}
			}
		})
	}
}

// A crawl that is stopped may leave its last line cut off, which ends the
// read without an error. A malformed line before the last is an error.
func TestCrawlReadUpToATornLastLine(t *testing.T) {
	j := testJob(job.Attack, "https://site.example/")
	crawl := crawlLine(t, "GET", "https://site.example/a") + crawlLine(t, "GET", "https://site.example/b")
	_, work, err := stepCommand(t, j, keysStep, crawl+`{"request":{"method":"GET","endpoint":"https://site.exa`)
	if err != nil {
		t.Fatalf("the key check's Command: %v", err)
	}
	if got, want := listed(t, work, "keys.txt"), []string{"https://site.example/a", "https://site.example/b"}; !slices.Equal(got, want) {
		t.Errorf("keys.txt = %q, want %q", got, want)
	}
	if _, _, err := stepCommand(t, j, keysStep, "{\"request\":\n"+crawl); err == nil {
		t.Error("the key check read a crawl with a malformed line")
	}
}

func TestVersionNamesKatana(t *testing.T) {
	fakeTools(t, map[string]string{"nuclei": nucleiVersion, "katana": katanaVersion})
	if v, err := nuclei.New().Version(t.Context()); err != nil || v != "3.11.1 with katana 1.9.0" {
		t.Fatalf("Version = %q, %v, want 3.11.1 with katana 1.9.0", v, err)
	}
}

func TestCheckFailsWithoutKatana(t *testing.T) {
	for name, tools := range map[string]map[string]string{
		"missing":           {"nuclei": nucleiVersion},
		"exits with error":  {"nuclei": nucleiVersion, "katana": "echo '[FTL] Could not create runner' >&2\nexit 1\n"},
		"prints no version": {"nuclei": nucleiVersion, "katana": "echo hello\n"},
	} {
		t.Run(name, func(t *testing.T) {
			fakeTools(t, tools)
			if err := nuclei.New().Check(t.Context()); err == nil {
				t.Fatal("Check passed")
			}
		})
	}
}

// The image's patched katana appends a line to katana-deadlines.txt for each
// wait it added a deadline to that ran past it: a page's load, a step back in
// history or a page's state, and a response's body. The crawl went on
// without the page, so it may have missed pages, and the step says it ended
// short, which times the job out with every finding partial, and so does a
// document's body, whose links katana never read. Another body's
// deadline alone leaves the crawl whole: the response is continued and its
// page goes on, and the one a contract run gave up on was an XHR of a
// document already replaced. A crawl that wrote none, such as one its own
// crawl duration ended, is whole too.
func TestCrawlEndsShortOnADeadlineKatanaReported(t *testing.T) {
	step := crawlStep(t, testJob(job.Attack, "https://site.example/"))
	for name, c := range map[string]struct {
		lines *string
		want  string
	}{
		"no file":    {nil, ""},
		"empty file": {new(""), ""},
		"one deadline": {
			new("[outrider] deadline page-state https://site.example/never-loads\n"),
			"the crawl stopped waiting, at a deadline, for the state of https://site.example/never-loads",
		},
		"several": {
			new("[outrider] deadline body:Image https://site.example/logo.png\n" +
				"[outrider] deadline page-state unknown\n" +
				"[outrider] deadline history-back https://site.example/account\n" +
				"[outrider] deadline page-load https://site.example/b\n"),
			"the crawl stopped waiting, at a deadline, for the state of a page and 2 more",
		},
		// A document's body katana never read holds links it never saw.
		"a document's body": {
			new("[outrider] deadline body:Document https://site.example/slow-page\n"),
			"the crawl stopped waiting, at a deadline, for the body of https://site.example/slow-page",
		},
		// The kind of line a contract run wrote, for an XHR of a document
		// a run of history steps had replaced, the crawl's only one.
		"an XHR's body alone": {new("[outrider] deadline body:XHR https://testtarget/api/js-only?n=0\n"), ""},
		"a script's body":     {new("[outrider] deadline body:Script https://site.example/app.js\n"), ""},
	} {
		t.Run(name, func(t *testing.T) {
			work := t.TempDir()
			if c.lines != nil {
				if err := os.WriteFile(filepath.Join(work, "katana-deadlines.txt"), []byte(*c.lines), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			err := step.Short(work)
			switch {
			case c.want == "" && err != nil:
				t.Fatalf("Short = %v, want the crawl whole", err)
			case c.want != "" && (err == nil || err.Error() != c.want):
				t.Fatalf("Short = %v, want %q", err, c.want)
			}
		})
	}
}
