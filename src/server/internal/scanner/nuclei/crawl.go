package nuclei

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"outrider/internal/finding"
	"outrider/internal/scanner/job"
	"outrider/internal/scanner/runner"
)

const (
	// crawler is katana's command, on the image's PATH.
	crawler = "katana"
	// crawlFile, in the work directory, is where katana writes each request
	// it made or found and its response, headers and bodies left out, as a
	// line of JSON. It never leaves work/, which the runner removes.
	crawlFile = "katana.jsonl"
	// crawlShare is the part of the job's time the crawl may take. The steps
	// after it share the rest.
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
	// deadlineFile, in the work directory, is where the image's patched
	// katana appends a line for each of its added deadlines that fires
	// (deploy/scanners/nuclei/katana.patch), which it is told through
	// deadlineEnv.
	deadlineFile = "katana-deadlines.txt"
	deadlineEnv  = "OUTRIDER_DEADLINE_LOG"
	// deadlineMark starts each such line: "[outrider] deadline <what> <url>".
	deadlineMark = "[outrider] deadline "

	// keysList, in the work directory, lists the crawled URLs the key check
	// fetches, one per line, as nuclei's -l reads them.
	keysList = "keys.txt"
	// keysFile, in the work directory, is where the key check writes each
	// finding as a line of JSON.
	keysFile = "keys.jsonl"
	// keyTemplates, under templatesDir, are nuclei's templates that look for
	// a leaked key in a response's body.
	keyTemplates = "http/exposures/tokens"
	// keysShare is the part of an Attack job's time left after the crawl that
	// the key check may take.
	keysShare = 0.1
	// maxKeyURLs caps the key check's URLs. nuclei sends the key templates'
	// identical requests once, as a cluster, but the pinned release still
	// sends about 34 requests a URL (238 for the test target's 7), so 100
	// URLs cost about 3,400 requests, under 3 minutes at 20 a second and
	// inside the step's share of an Attack job.
	maxKeyURLs = 100

	// dastList, in the work directory, lists the crawled URLs the fuzzing
	// fuzzes, one per line.
	dastList = "dast.txt"
	// dastFile, in the work directory, is where the fuzzing writes each
	// finding as a line of JSON.
	dastFile = "dast.jsonl"
	// dastShare is the part of an Attack job's time left after the crawl and
	// the key check that the fuzzing may take. nuclei's own run, last, gets
	// the rest.
	dastShare = 0.25
	// maxDASTURLs caps the fuzzing's URLs. The pinned DAST templates send
	// about 150 requests a URL with one parameter (154 for each of the test
	// target's 2), so 100 such URLs cost about 15,000.
	maxDASTURLs = 100
	// dastPhase is the fuzzing's phase, which its progress keeps in front.
	dastPhase = "fuzzing crawled parameters"
)

// backgroundHosts are the hosts Chromium sends requests of its own to,
// which katana's switches do not stop: network time, the account list, the
// GCM check-in, the autofill server, the optimization models and the search
// page's prefetch, whatever page it loads, and its connectivity check, which
// a contract run saw while a navigation after a form post hung. Through
// egress each would be refused and listed against the scan. chromiumArgs
// sends them direct, where Chromium fails each name itself, so no lookup is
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

// crawlStep is an Attack job's first step: katana crawls the job's URLs in
// the image's Chromium through the job's proxy and writes the requests it
// made and found to crawlFile, which the key check and the fuzzing read.
// katana's own crawl duration, crawlStop before the step's deadline, ends a
// crawl that has more to crawl. A crawl the runner stops at its share times
// the job out, since the steps after it find nothing on a page it never
// reached, and so does one that gave up on a page (crawlCut).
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
		Short:  crawlCut,
	}
}

// deadlineWaits names, for a job's error, what each of the patched katana's
// added deadlines that crawlCut counts bounds: a page's load, its state, a
// step back in history to it, and a document's body.
var deadlineWaits = map[string]string{
	"page-load":     "the load of",
	"page-state":    "the state of",
	"history-back":  "a step back in history to",
	"body:Document": "the body of",
}

// crawlCut reports a crawl that gave up waiting on a page, as the image's
// patched katana writes each of its added deadlines that fires on its own
// timer to deadlineFile in work: a page whose navigation never committed or
// that never finished loading, a step back in history that never came back,
// or a document whose body katana never read, nor the links it holds. The
// crawl went on without that page, so it may have missed the pages beyond
// it, unlike a crawl duration that ran out, which leaves the crawl whole and
// makes katana report nothing. The body of anything but a document,
// body:XHR or body:Script say, does not count: the response is then
// continued and its page goes on, and one fired in 1 of 3 contract runs for
// an XHR whose document a run of history steps had already replaced, which
// missed nothing. A crawl that wrote none of the counted ones is whole.
func crawlCut(work string) error {
	b, err := os.ReadFile(filepath.Join(work, deadlineFile))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read the crawl's deadlines: %w", err)
	}
	var first, target string
	count := 0
	for line := range strings.Lines(string(b)) {
		what, url, _ := strings.Cut(strings.TrimPrefix(strings.TrimSpace(line), deadlineMark), " ")
		if _, counted := deadlineWaits[what]; !counted {
			continue
		}
		if count == 0 {
			first, target = deadlineWaits[what], url
		}
		count++
	}
	if count == 0 {
		return nil
	}
	// katana writes unknown for a page whose URL it could not read either.
	if target == "unknown" {
		target = "a page"
	}
	more := ""
	if count > 1 {
		more = " and " + strconv.Itoa(count-1) + " more"
	}
	return fmt.Errorf("the crawl stopped waiting, at a deadline, for %s %s%s", first, target, more)
}

// crawlCommand writes the job's URLs to work and returns the katana run that
// crawls them in the image's Chromium through the job's proxy, with the
// job's session on every request to the start URL's host, until left, the
// time before the step's deadline, is nearly up. With under minCrawl left
// it returns no command. Chromium runs the pages' scripts and clicks, and in
// a job without a session -aff fills in and submits each form katana finds,
// which an Attack scan may: Steps runs no crawl at Safe.
func crawlCommand(j job.Job, work string, left time.Duration) (*exec.Cmd, error) {
	if left < minCrawl {
		return nil, nil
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
		"-headless",
		"-system-chrome-path", chromium,
		// Chromium's sandbox needs its setuid helper, which
		// no-new-privileges stops, or user namespaces, which Docker's
		// default seccomp profile refuses. It runs inside the container's
		// confinement instead.
		"-no-sandbox",
		"-proxy", "http://" + net.JoinHostPort(proxyHost, proxyPort),
		// -rl and -c bound katana's own HTTP client, which the headless
		// crawl does not use: its one browser sends a page's requests as
		// fast as the page asks, ten at once from the test target's bundle.
		// -rl takes the job's rate all the same, and -c its lowest. -p 1
		// crawls one start URL at a time.
		"-rl", strconv.Itoa(j.Rate.RequestsPerSecond),
		"-c", "1",
		"-p", "1",
		// The start URL's host alone. The default, rdn, reaches its sibling
		// subdomains.
		"-fs", "fqdn",
		"-jc",
		"-xhr",
		"-jsonl",
		"-o", filepath.Join(work, crawlFile),
		// katana prints each result to its output as well as to crawlFile,
		// and the runner logs that output. A request's headers carry the
		// session, so no result holds a header or a raw message: the
		// requests' endpoints, methods and bodies and the responses' status
		// stay, and nothing katana writes quotes the session. No step reads
		// a response's body, which a page that echoes the session would
		// hold, so none is kept.
		"-or",
		"-ob",
		"-eof", "headers",
		"-ct", strconv.Itoa(perURL) + "s",
		"-duc",
		"-silent",
		"-nc",
	}, chromiumArgs(proxyHost), crawlSessionArgs(j.Headers))
	// The arguments are this adapter's own flags and the job's values,
	// checked above, each an argument of its own with no shell between.
	cmd := exec.Command(crawler, args...) //nolint:gosec,noctx // gosec G204: see above. noctx: the runner owns the process and stops it itself
	cmd.Dir = work
	cmd.Env = append(os.Environ(), "HOME="+home, "TMPDIR="+home, deadlineEnv+"="+filepath.Join(work, deadlineFile))
	return cmd, nil
}

// chromiumArgs returns the -ho arguments that give katana's Chromium the
// one hardened configuration of every scan, direct or through Tor, for a job
// whose proxy is proxyHost, with the image's managed policy
// (deploy/scanners/nuclei/chromium-policy.json) and TZ:
//
//   - host-resolver-rules fails every name but proxyHost inside Chromium, so
//     it resolves its proxy alone and looks up no other name itself, its DNS
//     prefetcher's included. ^NOTFOUND is not a valid host, which makes
//     Chromium fail the name before any lookup. The ~NOTFOUND of Chromium's
//     older documentation is a host it looks up, as Chromium 150's net log
//     shows. goflags splits a -ho value at each comma no backslash escapes,
//     so the rules' comma is escaped and they reach Chromium as one switch.
//   - proxy-bypass-list sends backgroundHosts direct, where those rules fail
//     each. It keeps katana's own entry, <-loopback>, which it replaces.
//   - lang and accept-lang give every page en-US, whatever the host's locale.
//   - force-webrtc-ip-handling-policy keeps WebRTC to UDP a proxy carries,
//     which no HTTP proxy does, so a page's peer connection gathers no
//     address of the container.
//
// proxyHost has passed job.Job.ProxyAddress, so it holds no comma, space or
// backslash.
func chromiumArgs(proxyHost string) []string {
	bypass := append([]string{"<-loopback>"}, backgroundHosts...)
	return []string{
		"-ho", "proxy-bypass-list=" + strings.Join(bypass, ";"),
		"-ho", `host-resolver-rules=MAP * ^NOTFOUND \, EXCLUDE ` + proxyHost,
		"-ho", "lang=en-US",
		"-ho", "accept-lang=en-US",
		"-ho", "force-webrtc-ip-handling-policy=disable_non_proxied_udp",
	}
}

// crawlSessionArgs returns the arguments that turn on the job's session h.
// Without one, the crawl fills in and submits every form it finds (-aff).
// With one, it takes one -H per header, which katana takes whole, commas and
// quotes included, and a -cos that puts every URL on a logout path
// (job.LogoutPath) out of the crawl's scope, so katana never follows a link
// to one, and it fills in no form. katana 1.9.0 checks no form's action
// against -cos, and hand runs against the test target showed -aff submit a
// logout form with the session. Without -aff a <button> inside a form is
// never clicked. Still, an <input type="submit"> logout control is clicked,
// since katana's own check for logout controls reads an element's text,
// which an input has none of, and so is any logout control with no logout
// text that acts through a script, and either can end the session.
//
// A Cookie becomes cookies of the start URL's host, which Chromium sends on
// every request to it, but a pair without an = is dropped then and never
// reaches the site during the crawl. katana adds every other header to each
// request inside the crawl's scope alone. The runner has checked the session
// with job.ValidateHeaders, which refuses a # that katana would cut a header
// at.
func crawlSessionArgs(h job.Headers) []string {
	if len(h) == 0 {
		return []string{"-aff"}
	}
	args := make([]string, 0, 2*len(h)+2)
	for _, hd := range h {
		args = append(args, "-H", hd.Name+": "+hd.Value)
	}
	return append(args, "-cos", job.LogoutPath.String())
}

// keysStep is an Attack job's second step: nuclei's key templates fetch the
// pages and scripts the crawl found, as keysTargets lists them, through the
// job's proxy with its session, and look for a leaked key in each body.
// katana keeps no body of its own for this: it writes none for a URL that a
// page it already read links to, which every script a page loads is.
func keysStep(j job.Job) runner.Step {
	return runner.Step{
		Name:  tool,
		Phase: "checking crawled pages for keys",
		Share: keysShare,
		Command: func(_ context.Context, work string, _ time.Time) (*exec.Cmd, error) {
			urls, err := keysTargets(filepath.Join(work, crawlFile), j)
			if err != nil || len(urls) == 0 {
				return nil, err
			}
			list, err := writeList(work, keysList, urls)
			if err != nil {
				return nil, err
			}
			// No key template asks interactsh for anything, so the check
			// starts no out-of-band client and sends its URLs and nothing
			// else.
			return scanCommand(j, work, list, keysFile, "-t", filepath.Join(templatesDir, keyTemplates), "-ni")
		},
		Progress: func(string) string { return "" },
		ExitOK:   Adapter{}.ExitOK,
	}
}

// dastStep is an Attack job's third step: nuclei's DAST templates fuzz the
// parameters of the crawled URLs that carry a query, as dastTargets lists
// them, through the job's proxy with its session, out-of-band checks
// included, as an Attack scan runs them. With none, the step is skipped and
// nuclei's own run gets its time.
func dastStep(j job.Job) runner.Step {
	a := Adapter{}
	return runner.Step{
		Name:  tool,
		Phase: dastPhase,
		Share: dastShare,
		Command: func(_ context.Context, work string, _ time.Time) (*exec.Cmd, error) {
			urls, err := dastTargets(filepath.Join(work, crawlFile), j)
			if err != nil || len(urls) == 0 {
				return nil, err
			}
			list, err := writeList(work, dastList, urls)
			if err != nil {
				return nil, err
			}
			// -dast runs the templates that fuzz a request's parts, and those
			// alone. Every payload of the pinned ones is written in the
			// template, none read from a wordlist, and -etags dos keeps out
			// any that a release tags as a denial of service.
			return scanCommand(j, work, list, dastFile,
				"-t", templatesDir, "-pt", "http", "-dast", "-etags", "dos", "-sj", "-si", statsInterval)
		},
		Progress: phased(dastPhase),
		ExitOK:   a.ExitOK,
	}
}

// phased returns the progress of a nuclei run whose phase is phase: how far
// the run is through its requests, as Adapter.Progress reads it, after the
// phase, so the job's phase still says which run it is.
func phased(phase string) func(line string) string {
	return func(line string) string {
		if progress := (Adapter{}).Progress(line); progress != "" {
			return phase + ": " + progress
		}
		return ""
	}
}

// keysTargets returns the URLs the key check of j fetches: the crawled GETs
// on a start URL's origin, one on each path, at most maxKeyURLs. The check
// is there for the bundles a page loads, so scripts come first, then the
// shallowest paths, then the URL's text, which on a large site keeps a
// deep /wp-content/.../app.js ahead of a hundred /2023/... pages.
func keysTargets(crawl string, j job.Job) ([]string, error) {
	return pickCrawled(crawl, j, maxKeyURLs, func(u *url.URL) (string, bool) {
		return origin(u) + u.EscapedPath(), true
	}, compareText, func(a, b *url.URL) int {
		return cmp.Or(
			cmp.Compare(rankScript(a), rankScript(b)),
			cmp.Compare(depth(a), depth(b)),
			compareText(a, b),
		)
	})
}

// dastTargets returns the URLs the fuzzing of j fuzzes: the crawled GETs on
// a start URL's origin that carry a query, one for each path and set of
// parameter names, at most maxDASTURLs: the shallowest paths first, then
// those with more parameters, then the URL's text. Of the URLs of one path
// and set of names it takes one whose values are not empty, which the
// templates fuzz as the site meant them, as search?q=test over search?q=.
func dastTargets(crawl string, j job.Job) ([]string, error) {
	return pickCrawled(crawl, j, maxDASTURLs, func(u *url.URL) (string, bool) {
		if u.RawQuery == "" {
			return "", false
		}
		names := slices.Sorted(maps.Keys(u.Query()))
		return origin(u) + u.EscapedPath() + "?" + strings.Join(names, "\x00"), true
	}, func(a, b *url.URL) int {
		return cmp.Or(cmp.Compare(emptyValues(a), emptyValues(b)), compareText(a, b))
	}, func(a, b *url.URL) int {
		return cmp.Or(
			cmp.Compare(depth(a), depth(b)),
			cmp.Compare(len(b.Query()), len(a.Query())),
			compareText(a, b),
		)
	})
}

// pickCrawled returns the crawled GETs in crawl on the origin of one of j's
// start URLs that key gives a key: of each key's URLs the one prefer puts
// first, then those in the order rank puts them, no more than limit of
// them. Neither depends on the order the crawl wrote its URLs in, so two
// scans of an unchanged site that crawls more than limit check the same
// ones. katana writes each link it finds, whether its crawl may follow it
// or not, so a job with a session leaves out every URL on a logout path
// (job.LogoutPath), which would end the session.
func pickCrawled(crawl string, j job.Job, limit int, key func(*url.URL) (string, bool), prefer, rank func(a, b *url.URL) int) ([]string, error) {
	crawled, err := crawledGETs(crawl, j.URLs)
	if err != nil {
		return nil, err
	}
	best := make(map[string]*url.URL, len(crawled))
	for _, u := range crawled {
		if len(j.Headers) > 0 && logsOut(u) {
			continue
		}
		k, ok := key(u)
		if !ok {
			continue
		}
		if kept, seen := best[k]; !seen || prefer(u, kept) < 0 {
			best[k] = u
		}
	}
	picked := slices.SortedFunc(maps.Values(best), rank)
	targets := make([]string, 0, min(len(picked), limit))
	for _, u := range picked[:min(len(picked), limit)] {
		targets = append(targets, u.String())
	}
	return targets, nil
}

// compareText orders two URLs by their text.
func compareText(a, b *url.URL) int {
	return strings.Compare(a.String(), b.String())
}

// rankScript is 0 for a URL whose path names a script, .js or .mjs, and 1
// for any other.
func rankScript(u *url.URL) int {
	path := strings.ToLower(u.Path)
	if strings.HasSuffix(path, ".js") || strings.HasSuffix(path, ".mjs") {
		return 0
	}
	return 1
}

// depth is how many segments u's path has, 0 for the root.
func depth(u *url.URL) int {
	path := strings.Trim(u.Path, "/")
	if path == "" {
		return 0
	}
	return strings.Count(path, "/") + 1
}

// emptyValues is how many of u's query values are empty.
func emptyValues(u *url.URL) int {
	n := 0
	for _, values := range u.Query() {
		for _, v := range values {
			if v == "" {
				n++
			}
		}
	}
	return n
}

// logsOut reports whether job.LogoutPath matches u's path and query, each
// percent-decoded as the site reads it. url.Parse has decoded the path. The
// query is decoded one &-separated piece at a time, and a piece stays as it
// stands only when its own decode fails, so a bad escape in one parameter
// never hides a logout value in another.
func logsOut(u *url.URL) bool {
	target := u.Path
	if u.RawQuery != "" {
		pieces := strings.Split(u.RawQuery, "&")
		for i, piece := range pieces {
			if decoded, err := url.PathUnescape(piece); err == nil {
				pieces[i] = decoded
			}
		}
		target += "?" + strings.Join(pieces, "&")
	}
	return job.LogoutPath.MatchString(target)
}

// crawledLine is the part of a line of katana's JSONL that the key check and
// the fuzzing read.
type crawledLine struct {
	Request struct {
		Method   string `json:"method"`
		Endpoint string `json:"endpoint"`
	} `json:"request"`
}

// crawledGETs returns the URLs of the GET requests in crawl, katana's JSONL,
// that lie on the origin of one of urls, the job's start URLs, each without
// its fragment, in the order katana wrote them. katana writes a request it
// made and one it found linked from a page alike. A missing file is a crawl
// that wrote nothing, and a torn last line, as a stopped crawl leaves, ends
// the read without an error.
func crawledGETs(crawl string, urls []string) ([]*url.URL, error) {
	origins := make(map[string]bool, len(urls))
	for _, raw := range urls {
		u, err := job.ParseStartURL(raw)
		if err != nil {
			return nil, err
		}
		origins[origin(u)] = true
	}
	f, err := os.Open(crawl)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("open the crawl: %w", err)
	}
	defer f.Close()
	var found []*url.URL
	r := bufio.NewReader(f)
	for n := 1; ; n++ {
		line, err := r.ReadBytes('\n')
		last := errors.Is(err, io.EOF)
		if err != nil && !last {
			return nil, fmt.Errorf("read the crawl: %w", err)
		}
		if len(bytes.TrimSpace(line)) > 0 {
			var c crawledLine
			if err := json.Unmarshal(line, &c); err != nil {
				if last {
					return found, nil
				}
				return nil, fmt.Errorf("%s, line %d: %w", crawlFile, n, err)
			}
			if u, ok := c.get(origins); ok {
				found = append(found, u)
			}
		}
		if last {
			return found, nil
		}
	}
}

// get returns c's URL, without its fragment, when c is a GET of an absolute
// URL on one of origins.
func (c crawledLine) get(origins map[string]bool) (*url.URL, bool) {
	if c.Request.Method != http.MethodGet {
		return nil, false
	}
	u, err := url.Parse(c.Request.Endpoint)
	if err != nil || !u.IsAbs() || u.Host == "" || !origins[origin(u)] {
		return nil, false
	}
	u.Fragment, u.RawFragment = "", ""
	return u, true
}

// origin returns u's scheme, host and port, its scheme's port when it names
// none, as two URLs of one origin both give it. Egress admits a scan's start
// URLs' hosts and ports alone, so a crawled URL on another is never fetched.
func origin(u *url.URL) string {
	scheme, port := strings.ToLower(u.Scheme), u.Port()
	if port == "" {
		switch scheme {
		case "http":
			port = "80"
		case "https":
			port = "443"
		}
	}
	return scheme + "://" + net.JoinHostPort(finding.NormalizeHost(u.Hostname()), port)
}
