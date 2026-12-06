package nuclei

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"outrider/internal/scanner/job"
	"outrider/internal/scanner/runner"
)

const (
	// crawler is katana's command, on the image's PATH.
	crawler = "katana"
	// crawlFile, in the work directory, is where katana writes each request
	// it made and its response, body included and headers left out, as a
	// line of JSON. It never leaves work/, which the runner removes.
	crawlFile = "katana.jsonl"
	// crawlShare is the part of the job's time the crawl may take. nuclei
	// gets the rest.
	crawlShare = 0.2
	// crawlHome, in the work directory, is katana's HOME and TMPDIR. Its
	// config, a resume file when it is stopped, and its Chromium's profile
	// all go there, so they go with the job.
	crawlHome = "katana"
	// chromium is the image's Chromium, which katana drives. Without a path
	// katana would download a browser of its own.
	chromium = "/usr/bin/chromium"
	// minCrawl is the least time before the step's deadline a crawl is worth
	// starting in. With less, the step is skipped and nuclei gets the time.
	minCrawl = time.Minute
	// crawlStop is how long before the step's deadline katana stops crawling
	// by itself, so it closes Chromium and finishes its output before the
	// runner stops it.
	crawlStop = 30 * time.Second
)

// backgroundHosts are the hosts Chromium sends requests of its own to,
// which katana's switches do not stop: network time, the account list, the
// GCM check-in, the autofill server, the optimization models and the search
// page's prefetch, whatever page it loads, and its connectivity check, which
// a contract run saw while a navigation after a form post hung. Through
// egress each would be refused and listed against the scan. browserArgs
// sends them direct and has Chromium fail each name itself, so no lookup is
// made and no connection opened. The cost is that a page's own request to
// one of them fails in the browser instead of being listed as refused. A
// Chromium that adds a host shows as a refusal in the contract test.
var backgroundHosts = []string{
	"clients2.google.com",
	"accounts.google.com",
	"android.clients.google.com",
	"content-autofill.googleapis.com",
	"optimizationguide-pa.googleapis.com",
	"www.google.com",
	"connectivitycheck.gstatic.com",
}

// crawlStep is the job's first step: katana crawls the job's URLs through
// the job's proxy and writes what it fetched, responses included, to
// crawlFile.
func crawlStep(j job.Job) runner.Step {
	return runner.Step{
		Name:  crawler,
		Phase: "crawling",
		Share: crawlShare,
		Command: func(_ context.Context, work string, deadline time.Time) (*exec.Cmd, error) {
			return crawlCommand(j, work, time.Until(deadline))
		},
		Progress: func(string) string { return "" },
		// katana exits 0 when its crawl ends, when its crawl duration runs
		// out and when it is stopped, and 1 on an error that stops it.
		ExitOK: func(code int) bool { return code == 0 },
	}
}

// crawlCommand writes the job's URLs to work and returns the katana run that
// crawls them through the job's proxy, with the job's session on every
// request to the start URL's host, until left, the time before the step's
// deadline, is nearly up. With under minCrawl left it returns no command.
//
// At Safe katana runs no browser: its headless crawl clicks every
// <input type="submit"> it finds, with or without -aff, and so submits the
// form around it. Its standard engine fetches each page and script, follows
// the links and the endpoints it finds in them, and fills in no form, so it
// misses the paths a script builds only as it runs. It sends GETs alone, but
// for an htmx hx-post, hx-put or hx-patch attribute, whose URL it requests
// with that method and no body, which katana v1.9.0 has no switch to stop.
// At Attack katana crawls in the image's Chromium, which runs the pages'
// scripts and clicks, and with -aff it fills in and submits each form.
func crawlCommand(j job.Job, work string, left time.Duration) (*exec.Cmd, error) {
	if left < minCrawl {
		return nil, nil
	}
	var levelArgs []string
	switch j.Level {
	case job.Safe:
	case job.Attack:
		levelArgs = append(browserArgs(), "-aff")
	default:
		return nil, fmt.Errorf("the job's level %v is not one katana crawls at", j.Level)
	}
	proxyHost, proxyPort, err := j.ProxyAddress()
	if err != nil {
		return nil, err
	}
	if err := checkRate(j.Rate); err != nil {
		return nil, err
	}
	list, err := writeTargets(work, j.URLs)
	if err != nil {
		return nil, err
	}
	// katana holds each start URL's crawl to -ct and crawls them one after
	// another, so they share the time up to crawlStop before the deadline,
	// in whole seconds and at least one, since katana reads 0 as no limit.
	perURL := max(int((left-crawlStop)/time.Second)/len(j.URLs), 1)
	home := filepath.Join(work, crawlHome)
	if err := os.MkdirAll(home, 0o700); err != nil {
		return nil, fmt.Errorf("create katana's home: %w", err)
	}
	args := slices.Concat([]string{
		"-list", list,
		"-proxy", "http://" + net.JoinHostPort(proxyHost, proxyPort),
		// The standard engine fetches one page at a time at the job's rate.
		// -p 1 crawls one start URL at a time.
		"-rl", strconv.Itoa(j.Rate.RequestsPerSecond),
		"-c", "1",
		"-p", "1",
		// The start URL's host alone. The default, rdn, reaches its sibling
		// subdomains.
		"-fs", "fqdn",
		"-jc",
		"-jsonl",
		"-o", filepath.Join(work, crawlFile),
		// katana prints each result to its output as well as to crawlFile,
		// and the runner logs that output. A request's headers carry the
		// session, so no result holds a header or a raw message: the
		// requests' endpoints, methods and bodies and the responses' status
		// and bodies stay, and nothing katana writes quotes the session.
		"-or",
		"-eof", "headers",
		"-ct", strconv.Itoa(perURL) + "s",
		"-duc",
		"-silent",
		"-nc",
	}, levelArgs, crawlSessionArgs(j.Headers))
	// The arguments are this adapter's own flags and the job's values,
	// checked above, each an argument of its own with no shell between.
	cmd := exec.Command(crawler, args...) //nolint:gosec,noctx // gosec G204: see above. noctx: the runner owns the process and stops it itself
	cmd.Dir = work
	cmd.Env = append(os.Environ(), "HOME="+home, "TMPDIR="+home)
	return cmd, nil
}

// browserArgs returns the arguments that crawl in the image's Chromium, as
// Attack alone does, with each XHR in the results. katana's -rl and -c do
// not hold the browser, which sends a page's requests as fast as the page
// asks, ten at once from the test target's bundle. backgroundHosts go
// direct and fail inside Chromium: the bypass list keeps katana's own
// entry, <-loopback>, which the argument replaces, and katana joins a -ho
// value it split at commas again, so each list arrives whole.
func browserArgs() []string {
	bypass := append([]string{"<-loopback>"}, backgroundHosts...)
	rules := make([]string, 0, len(backgroundHosts))
	for _, host := range backgroundHosts {
		rules = append(rules, "MAP "+host+" ~NOTFOUND")
	}
	return []string{
		"-headless",
		"-system-chrome-path", chromium,
		// Chromium's sandbox needs its setuid helper, which
		// no-new-privileges stops, or user namespaces, which Docker's
		// default seccomp profile refuses. It runs inside the container's
		// confinement instead.
		"-no-sandbox",
		"-xhr",
		"-ho", "proxy-bypass-list=" + strings.Join(bypass, ";"),
		"-ho", "host-resolver-rules=" + strings.Join(rules, ","),
	}
}

// crawlSessionArgs returns one -H per session header, which katana takes
// whole, commas and quotes included. At Safe katana sends each as it stands
// on every request inside the crawl's scope. At Attack a Cookie becomes
// cookies of the start URL's host, which Chromium sends on every request to
// it, but a pair without an = is dropped then and never reaches the site
// during the crawl, and katana adds every other header to each request
// inside the crawl's scope alone. The runner has checked the session with
// job.ValidateHeaders, which refuses a # that katana would cut a header at.
func crawlSessionArgs(h job.Headers) []string {
	args := make([]string, 0, 2*len(h))
	for _, hd := range h {
		args = append(args, "-H", hd.Name+": "+hd.Value)
	}
	return args
}
