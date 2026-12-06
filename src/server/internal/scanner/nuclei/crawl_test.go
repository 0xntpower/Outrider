package nuclei_test

import (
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

// crawlStep returns the first of j's steps, katana's crawl.
func crawlStep(t *testing.T, j job.Job) runner.Step {
	t.Helper()
	steps, err := nuclei.New().Steps(j)
	if err != nil {
		t.Fatalf("Steps: %v", err)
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

// A nuclei job crawls the site with katana first, on a fifth of the job's
// time, and then runs nuclei to the job's deadline, at either level.
func TestStepsCrawlWithKatanaFirst(t *testing.T) {
	for _, level := range []job.Level{job.Safe, job.Attack} {
		j := testJob(level, "https://site.example/")
		j.Headers = fixtureSession
		steps, err := nuclei.New().Steps(j)
		if err != nil {
			t.Fatalf("%v Steps: %v", level, err)
		}
		if len(steps) != 2 || steps[0].Name != "katana" || steps[0].Share != 0.2 ||
			steps[1].Name != "nuclei" || steps[1].Share != 1 {
			t.Fatalf("%v steps = %+v, want katana with a share of 0.2, then nuclei with 1", level, steps)
		}
		work := t.TempDir()
		got, err := steps[1].Command(t.Context(), work, j.Deadline)
		if err != nil {
			t.Fatalf("%v nuclei's step: %v", level, err)
		}
		want, err := nuclei.New().Command(t.Context(), j, work)
		if err != nil {
			t.Fatalf("%v Command: %v", level, err)
		}
		if got.Path != want.Path || !slices.Equal(got.Args, want.Args) || got.Dir != want.Dir || !slices.Equal(got.Env, want.Env) {
			t.Fatalf("%v nuclei's step runs %q %q in %q, want Command's %q %q in %q", level, got.Path, got.Args, got.Dir, want.Path, want.Args, want.Dir)
		}
	}
}

func TestCrawlCommandSafe(t *testing.T) {
	cmd, work := crawl(t, testJob(job.Safe, "https://site.example/", "http://site.example:8080/login?next=/"), 10*time.Minute)
	args := cmd.Args[1:]
	// Every request through egress at the job's rate, one start URL and one
	// page at a time, the start URL's host alone, endpoints in scripts, each
	// request and its response written as JSON without a header or a raw
	// message, no update check and no colour.
	wantArgs(t, args, map[string]string{
		"-list":  filepath.Join(work, "targets.txt"),
		"-proxy": proxy,
		"-rl":    "20",
		"-c":     "1",
		"-p":     "1",
		"-fs":    "fqdn",
		"-o":     filepath.Join(work, "katana.jsonl"),
		"-eof":   "headers",
	}, "-jc", "-jsonl", "-or", "-duc", "-silent", "-nc")
	targets, err := os.ReadFile(filepath.Join(work, "targets.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if want := "https://site.example/\nhttp://site.example:8080/login?next=/\n"; string(targets) != want {
		t.Errorf("targets.txt = %q, want %q", targets, want)
	}
	// Safe runs no browser, since katana's headless crawl clicks every
	// <input type="submit"> it finds, which submits its form, and fills in
	// no form. No level turns on the knowledge base, and the responses keep
	// their bodies, which nuclei reads.
	for _, flag := range []string{
		"-headless", "-hl", "-hybrid", "-hh", "-system-chrome-path", "-no-sandbox", "-ho", "-xhr",
		"-aff", "-automatic-form-fill", "-kb", "-knowledge-base", "-kb-secrets", "-kb-validate-secrets", "-kb-endpoints",
		"-ob", "-omit-body", "-H",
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
		cmd, _ := crawl(t, testJob(job.Safe, urls...), c.left)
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

// Chromium asks seven Google hosts for its own reasons, which egress would
// refuse. katana sends them direct instead of through
// egress, and Chromium fails each name itself, so no lookup is made and no
// connection opened.
func TestCrawlCommandFailsChromiumsOwnHosts(t *testing.T) {
	cmd, _ := crawl(t, testJob(job.Attack, "https://site.example/"), 10*time.Minute)
	options := valuesOf(cmd.Args, "-ho")
	if len(options) != 2 {
		t.Fatalf("-ho %q, want two", options)
	}
	bypass, bypassOK := strings.CutPrefix(options[0], "proxy-bypass-list=")
	rules, rulesOK := strings.CutPrefix(options[1], "host-resolver-rules=")
	if !bypassOK || !rulesOK {
		t.Fatalf("-ho %q, want the proxy bypass list, then the host resolver rules", options)
	}
	hosts := strings.Split(bypass, ";")
	// katana's own entry stays, which keeps loopback on the proxy.
	if hosts[0] != "<-loopback>" || len(hosts) != 8 || !slices.Contains(hosts, "accounts.google.com") ||
		!slices.Contains(hosts, "connectivitycheck.gstatic.com") {
		t.Fatalf("the bypass list %q, want <-loopback> and Chromium's seven hosts", hosts)
	}
	want := make([]string, 0, len(hosts)-1)
	for _, host := range hosts[1:] {
		want = append(want, "MAP "+host+" ~NOTFOUND")
	}
	if got := strings.Split(rules, ","); !slices.Equal(got, want) {
		t.Errorf("the resolver rules %q, want %q", got, want)
	}
}

// At Attack katana crawls in the image's Chromium, which runs the pages'
// scripts, so it finds the endpoints a script builds as it runs and the XHRs
// it sends, and it fills in and submits each form it finds.
func TestCrawlCommandAttackCrawlsInABrowserAndFillsForms(t *testing.T) {
	cmd, _ := crawl(t, testJob(job.Attack, "https://site.example/"), 10*time.Minute)
	wantArgs(t, cmd.Args[1:], map[string]string{"-system-chrome-path": "/usr/bin/chromium", "-proxy": proxy},
		"-headless", "-no-sandbox", "-xhr", "-aff", "-jc", "-or")
	if slices.Contains(cmd.Args, "-kb") {
		t.Errorf("args %q turn on the knowledge base", cmd.Args)
	}
}

func TestCrawlCommandPassesTheSession(t *testing.T) {
	j := testJob(job.Safe, "https://site.example/")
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

// A crawl left under a minute would end before Chromium found anything, so
// the step is skipped and nuclei gets the time.
func TestCrawlSkippedUnderAMinute(t *testing.T) {
	work := t.TempDir()
	cmd, err := crawlStep(t, testJob(job.Safe, "https://site.example/")).Command(t.Context(), work, time.Now().Add(50*time.Second))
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
		"no level":  func(j *job.Job) { j.Level = 0 },
		"no rate":   func(j *job.Job) { j.Rate.RequestsPerSecond = 0 },
		"bad proxy": func(j *job.Job) { j.Proxy = "http://a,b:3128" },
	} {
		t.Run(name, func(t *testing.T) {
			j := testJob(job.Safe, "https://site.example/")
			change(&j)
			if _, err := crawlStep(t, j).Command(t.Context(), t.TempDir(), time.Now().Add(10*time.Minute)); err == nil {
				t.Fatal("Command accepted the job")
			}
		})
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
