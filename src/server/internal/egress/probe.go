package egress

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/proxy"

	"outrider/internal/platform/safego"
)

// ProbeRound is when the server has a scan's start URLs probed: as the scan
// starts, or as it ends.
type ProbeRound string

const (
	// ProbeStart is the probe before the scan's jobs are written.
	ProbeStart ProbeRound = "start"
	// ProbeEnd is the probe once the scan's jobs have ended.
	ProbeEnd ProbeRound = "end"
)

// valid reports whether r is one of the rounds, which a result file's name
// holds.
func (r ProbeRound) valid() bool {
	return r == ProbeStart || r == ProbeEnd
}

// ProbeRequest is probe.json, which the server writes beside the Tor scope, or
// beside the direct scope for a direct scan.
type ProbeRequest struct {
	ScanID int64      `json:"scan_id"`
	Round  ProbeRound `json:"round"`
	URLs   []string   `json:"urls"`
}

// ProbeResult is one start URL's verdict. A URL that did not answer through
// Tor after a retry is Blocked, with Reason "no answer through Tor". In direct
// mode it is Blocked with what egress found of its host, ReasonResolve,
// ReasonPrivate or ReasonUnreachable, or "no answer" when its host took the
// connection and gave no answer.
//
// A probe follows the site's redirects while the scope admits their targets,
// and Status, Blocked and Reason judge the last answer. Location is the last
// redirect target the probe saw, resolved against the URL that redirected to
// it, and empty when the URL's own answer is no redirect: the page the
// redirects led to, the target the scope refused, where the probe stopped and
// judged that redirect, or the last redirect's target once the probe has
// followed five.
//
// A URL egress did not fetch, since it is no valid http or https URL or the
// scope does not admit it, has Blocked false, Status 0 and the refusal as
// Reason.
type ProbeResult struct {
	URL      string `json:"url"`
	Blocked  bool   `json:"blocked"`
	Status   int    `json:"status,omitempty"`
	Reason   string `json:"reason,omitempty"`
	Location string `json:"location,omitempty"`
}

// ProbeFileName is the probe request's name, in the scope file's directory.
const ProbeFileName = "probe.json"

const (
	// probeResultExt ends the name of every probe result file.
	probeResultExt = ".probe.json"
	// maxProbeFileSize caps a read of a probe request or its results. A site
	// has at most 20 start URLs.
	maxProbeFileSize = 1 << 20
	// probeAttemptTimeout bounds one attempt at one URL, every redirect it
	// follows included, from the first dial, which may wait for Tor to build a
	// circuit, to the last byte read.
	probeAttemptTimeout = 45 * time.Second
	// maxProbeBody is as much of an answer's body as a probe reads.
	maxProbeBody = 256 << 10
	// maxProbeRedirects is how many redirects one attempt follows at most.
	maxProbeRedirects = 5
	// probeParallel is how many URLs are probed at once.
	probeParallel = 4
	// directRetryPause is how long a direct probe waits before it tries a URL
	// that got no answer again, so a DNS or dial blip shorter than that fails
	// one attempt, not both. Through Tor the retry needs no pause, since it
	// leaves on a circuit of its own.
	directRetryPause = 3 * time.Second
	// probeUserAgent is the user agent of Tor Browser 16 on Windows, based on
	// Firefox ESR 153, so the site answers the probe as it answers a Tor
	// visitor.
	probeUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:153.0) Gecko/20100101 Firefox/153.0"
	// reasonNotProbeable is the Reason of a URL egress cannot fetch at all.
	reasonNotProbeable = "not a valid http or https URL"
)

// probePasswords are the SOCKS passwords of a probe's attempt and its retry,
// so in Tor mode each lands on a circuit of its own. Neither is an address, so
// neither is a scanner's.
var probePasswords = [...]string{"probe", "probe-retry"}

// ProbeResultName is "<scan id>-<round>.probe.json", in the Tor egress's log
// directory, or the direct egress's for a direct scan.
func ProbeResultName(scanID int64, round ProbeRound) string {
	return strconv.FormatInt(scanID, 10) + "-" + string(round) + probeResultExt
}

// RunProbes runs until ctx ends. Every poll it reads probe.json from the scope
// file's directory, and for a request whose scan the scope names and whose
// result file does not exist yet, fetches each URL and writes the results to
// LogDir, then removes other scans' result files.
//
// It runs in both modes: the direct egress serves probes too, for the server's
// check of a start URL that redirects out of the scan's scope. The probe is
// the same in both, and only its dial differs: in Tor mode it goes through Tor
// with the scope's Isolation as the user name and "probe", or "probe-retry"
// for the one retry, as the password, and in direct mode to the host's vetted
// addresses.
// A probe is a plain GET with a browser's User-Agent and Accept: text/html,
// which follows up to five redirects the scope admits with the same
// credentials and reads at most 256 KiB of a body, four URLs at a time. A URL
// the scope does not admit is never fetched, and its result says why.
//
// Before each request a probe reads the scope, and once the scope names
// another scan or none the round stops and writes nothing, so a scan that
// ended cannot hold the probes the next one needs.
//
// A poll that fails is logged and tried again at the next. RunProbes returns
// nil once ctx ends, and an error matching safego.ErrPanic when a probe
// panicked.
func (p *Proxy) RunProbes(ctx context.Context, poll time.Duration) error {
	tick := time.NewTicker(poll)
	defer tick.Stop()
	for ctx.Err() == nil {
		if err := p.answerProbe(ctx); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
		case <-tick.C:
		}
	}
	return nil
}

// answerProbe answers the probe request beside the scope file when one is
// due. Its error is a probe's panic, and it logs every other failure.
func (p *Proxy) answerProbe(ctx context.Context) error {
	req, s, ok := p.dueProbe(ctx)
	if !ok {
		return nil
	}
	p.Logger.InfoContext(ctx, "probing start URLs", "scan_id", req.ScanID, "round", req.Round, "urls", len(req.URLs))
	results, complete, err := p.probeURLs(ctx, s, req.URLs)
	if err != nil {
		return fmt.Errorf("probe the %s URLs of scan %d: %w", req.Round, req.ScanID, err)
	}
	switch {
	case complete:
		p.saveProbeResults(ctx, req, results)
	case ctx.Err() == nil:
		p.Logger.InfoContext(ctx, "the scope no longer names the scan, so its probes stopped", "scan_id", req.ScanID,
			"round", req.Round)
	default:
		// Shutdown cut the round short, and the request stays unanswered for
		// the next start.
	}
	return nil
}

// saveProbeResults writes the results of req for the server, then removes the
// results of other scans. It logs a failure, and the request whose results it
// could not write is answered again at the next poll.
//
// ponytail: a write that keeps failing makes every poll probe the URLs again,
// until the server stops waiting for them and clears the scope. Keep the
// unwritten results and retry only the write if that load on the site ever
// matters.
func (p *Proxy) saveProbeResults(ctx context.Context, req ProbeRequest, results []ProbeResult) {
	if err := writeProbeResults(p.LogDir, ProbeResultName(req.ScanID, req.Round), results); err != nil {
		p.Logger.WarnContext(ctx, "cannot write the probe results", "scan_id", req.ScanID, "round", req.Round, "error", err)
		return
	}
	if err := pruneProbeResults(p.LogDir, req.ScanID); err != nil {
		// What is left goes after the next scan's probe.
		p.Logger.WarnContext(ctx, "cannot remove the probe results of other scans", "scan_id", req.ScanID, "error", err)
	}
}

// dueProbe returns the probe request beside the scope file, and the scope,
// when the request is for the scan the scope names and has no results yet.
func (p *Proxy) dueProbe(ctx context.Context) (ProbeRequest, Scope, bool) {
	req, found, err := readProbeRequest(filepath.Dir(p.ScopePath))
	if err != nil {
		p.Logger.WarnContext(ctx, "cannot read the probe request", "error", err)
		return ProbeRequest{}, Scope{}, false
	}
	if !found {
		return ProbeRequest{}, Scope{}, false
	}
	s, found, err := ReadScope(p.ScopePath)
	if err != nil {
		p.Logger.WarnContext(ctx, "cannot read the scope for a probe", "scan_id", req.ScanID, "error", err)
		return ProbeRequest{}, Scope{}, false
	}
	if !found || s.ScanID != req.ScanID {
		return ProbeRequest{}, Scope{}, false
	}
	answered, err := probeAnswered(p.LogDir, ProbeResultName(req.ScanID, req.Round))
	if err != nil {
		p.Logger.WarnContext(ctx, "cannot look for the probe results", "scan_id", req.ScanID, "error", err)
		return ProbeRequest{}, Scope{}, false
	}
	return req, s, !answered
}

// probeURLs probes each of urls the scope admits, probeParallel at a time,
// and returns a result for every one of urls, in their order. complete is
// false when the round stopped short, because ctx ended or the scope stopped
// naming s's scan. Its error is a probe's panic.
func (p *Proxy) probeURLs(ctx context.Context, s Scope, urls []string) ([]ProbeResult, bool, error) {
	ctx, stopRound := context.WithCancel(ctx)
	defer stopRound()
	results := make([]ProbeResult, len(urls))
	next := make(chan int, len(urls))
	for i, raw := range urls {
		if reason := p.probeRefusal(s, raw); reason != "" {
			p.Logger.WarnContext(ctx, "not probing a start URL", "scan_id", s.ScanID, "url", raw, "reason", reason)
			results[i] = ProbeResult{URL: raw, Reason: reason}
			continue
		}
		next <- i
	}
	close(next)
	workers := make([]<-chan error, 0, probeParallel)
	for range min(probeParallel, len(next)) {
		workers = append(workers, safego.Go(func() error {
			for i := range next {
				result, current := p.probe(ctx, s, urls[i])
				if !current {
					stopRound()
					return nil
				}
				results[i] = result
			}
			return nil
		}))
	}
	errs := make([]error, 0, len(workers))
	for _, w := range workers {
		errs = append(errs, <-w)
	}
	return results, ctx.Err() == nil, errors.Join(errs...)
}

// probeRefusal is why a probe may not fetch raw under s, or "" when it may:
// raw must be an http or https URL that the scope admits in the proxy's mode.
func (p *Proxy) probeRefusal(s Scope, raw string) string {
	d, err := probeDestination(raw)
	if err != nil {
		return reasonNotProbeable
	}
	if ok, reason := p.admits(s, d); !ok {
		return reason
	}
	return ""
}

// probeDestination is where a probe of raw connects. Only http and https URLs
// are probed, on their scheme's port unless the URL names one.
func probeDestination(raw string) (destination, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return destination{}, fmt.Errorf("parse %q: %w", raw, err)
	}
	var port string
	switch u.Scheme {
	case "http":
		port = "80"
	case "https":
		port = "443"
	default:
		return destination{}, fmt.Errorf("%q is neither http nor https", raw)
	}
	if u.Port() != "" {
		port = u.Port()
	}
	return newDestination(http.MethodGet, u.Hostname(), port, u.Scheme == "http")
}

// probe fetches rawURL, a URL the scope admits, once more when the first
// attempt gets no answer, after directRetryPause in direct mode, and judges
// the answer. It reports false, with no result, once the round is over: the
// scope no longer names s's scan, or ctx ended.
func (p *Proxy) probe(ctx context.Context, s Scope, rawURL string) (ProbeResult, bool) {
	var last error
	for i, password := range probePasswords {
		if i > 0 && !p.torMode() && !pause(ctx, directRetryPause) {
			return ProbeResult{}, false
		}
		result, err := p.fetchProbe(ctx, s, password, rawURL)
		if errors.Is(err, errScopeMovedOn) || ctx.Err() != nil {
			return ProbeResult{}, false
		}
		if err != nil {
			p.Logger.WarnContext(ctx, "a probe got no answer", "scan_id", s.ScanID, "url", rawURL, "error", err)
			last = err
			continue
		}
		p.Logger.InfoContext(ctx, "probe answered", "scan_id", s.ScanID, "url", rawURL, "status", result.Status,
			"blocked", result.Blocked, "reason", result.Reason, "location", result.Location)
		return result, true
	}
	return ProbeResult{URL: rawURL, Blocked: true, Reason: p.noAnswer(last)}, true
}

// pause waits d under ctx, and reports false when ctx ended first.
func pause(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// noAnswer is the Reason of a probe that got no answer, err the last
// attempt's: through Tor, which resolves and dials at the exit, only that it
// got none, and in direct mode what egress found of the host, which the
// dial's error says, as ProbeResult describes.
func (p *Proxy) noAnswer(err error) string {
	if p.torMode() {
		return "no answer through Tor"
	}
	if re, ok := errors.AsType[*refusalError](err); ok {
		return re.reason
	}
	if errors.Is(err, errUnreachable) {
		return ReasonUnreachable
	}
	return "no answer"
}

// probeAnswer is one answer a probe got.
type probeAnswer struct {
	status int
	header http.Header
	// body is the first maxProbeBody bytes of the answer's body.
	body []byte
	// location is a 3xx's Location, resolved against the request's URL, and
	// nil for any other answer.
	location *url.URL
}

// fetchProbe makes one attempt at rawURL under s, every request of it through
// the dial of password's attempt. It follows a redirect while the scope admits
// its target, up to maxProbeRedirects, and judges the last answer. Before each
// request it reads the scope, and once the scope no longer names s's scan it
// gives up with errScopeMovedOn.
func (p *Proxy) fetchProbe(ctx context.Context, s Scope, password, rawURL string) (ProbeResult, error) {
	ctx, cancel := context.WithTimeout(ctx, probeAttemptTimeout)
	defer cancel()
	transport := &http.Transport{
		DialContext: p.probeDial(s, password),
		// The probe asks whether the site answers, not how well it does TLS.
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10}, //nolint:gosec,forbidigo // the verdict feeds no finding, and the certificate and protocol check is testssl.sh's
		// Every request dials again, with the attempt's credentials.
		DisableKeepAlives: true,
	}
	result := ProbeResult{URL: rawURL}
	target := rawURL
	for hop := 0; ; hop++ {
		if !p.scopeNames(ctx, s.ScanID) {
			return ProbeResult{}, errScopeMovedOn
		}
		answer, err := fetchOnce(ctx, transport, target)
		if err != nil {
			return ProbeResult{}, err
		}
		if answer.location != nil {
			result.Location = answer.location.String()
		}
		if !p.followsRedirect(ctx, s, answer, hop) {
			result.Status = answer.status
			result.Blocked, result.Reason = ClassifyBlock(answer.status, answer.header, answer.body)
			return result, nil
		}
		target = answer.location.String()
	}
}

// followsRedirect reports whether a probe follows answer, the answer to its
// hop-th redirect, 0 for the URL itself: a redirect whose target the scope
// admits, while fewer than maxProbeRedirects have been followed.
func (p *Proxy) followsRedirect(ctx context.Context, s Scope, answer probeAnswer, hop int) bool {
	if answer.location == nil || hop == maxProbeRedirects {
		return false
	}
	if reason := p.probeRefusal(s, answer.location.String()); reason != "" {
		p.Logger.InfoContext(ctx, "a probe stops at a redirect the scope does not admit", "scan_id", s.ScanID,
			"location", answer.location.String(), "reason", reason)
		return false
	}
	return true
}

// fetchOnce GETs target through transport, as a probe does.
func fetchOnce(ctx context.Context, transport http.RoundTripper, target string) (probeAnswer, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, http.NoBody)
	if err != nil {
		return probeAnswer{}, fmt.Errorf("probe request for %s: %w", target, err)
	}
	req.Header.Set("User-Agent", probeUserAgent)
	req.Header.Set("Accept", "text/html")
	// A Transport never follows a redirect, only a Client does, so each one
	// the probe follows is checked against the scope first.
	resp, err := transport.RoundTrip(req)
	if err != nil {
		return probeAnswer{}, fmt.Errorf("probe %s: %w", target, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxProbeBody))
	if err != nil {
		return probeAnswer{}, fmt.Errorf("read the answer of %s: %w", target, err)
	}
	answer := probeAnswer{status: resp.StatusCode, header: resp.Header, body: body}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		// A 3xx without a Location, or with one that does not parse, leads
		// nowhere, and is judged itself.
		if location, err := resp.Location(); err == nil {
			answer.location = location
		}
	}
	return answer, nil
}

// scopeNames reports whether the scope file names scanID. A scope egress
// cannot read names no scan, so a probe stops rather than go on without one.
func (p *Proxy) scopeNames(ctx context.Context, scanID int64) bool {
	s, found, err := ReadScope(p.ScopePath)
	if err != nil {
		p.Logger.WarnContext(ctx, "cannot read the scope during a probe, so it stops", "scan_id", scanID, "error", err)
		return false
	}
	return found && s.ScanID == scanID
}

// probeDial is the dial of password's attempt under s. In Tor mode it goes
// through Tor with the scan's nonce as the user name, so the probe leaves on a
// circuit no scanner's stream shares. In direct mode it dials the host's vetted
// addresses, as plain HTTP does.
func (p *Proxy) probeDial(s Scope, password string) DialFunc {
	if p.torMode() {
		return p.dialTor(&proxy.Auth{User: s.Isolation, Password: password})
	}
	return p.dialForward
}

// readProbeRequest reads the probe request in dir. ok is false when there is
// none.
func readProbeRequest(dir string) (req ProbeRequest, ok bool, err error) {
	path := filepath.Join(dir, ProbeFileName)
	var b []byte
	err = inDir(dir, func(r *os.Root) (err error) {
		b, ok, err = readCapped(r, ProbeFileName, maxProbeFileSize)
		return err
	})
	if err != nil {
		return ProbeRequest{}, false, fmt.Errorf("read probe request %s: %w", path, err)
	}
	if !ok {
		return ProbeRequest{}, false, nil
	}
	if err := json.Unmarshal(b, &req); err != nil {
		return ProbeRequest{}, false, fmt.Errorf("decode probe request %s: %w", path, err)
	}
	if req.ScanID < 1 || !req.Round.valid() {
		return ProbeRequest{}, false, fmt.Errorf("probe request %s names scan %d and round %q", path, req.ScanID, req.Round)
	}
	return req, true, nil
}

// probeAnswered reports whether dir holds the probe result file name.
func probeAnswered(dir, name string) (bool, error) {
	var answered bool
	err := inDir(dir, func(r *os.Root) error {
		_, err := r.Lstat(name)
		answered = err == nil
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	})
	if err != nil {
		return false, fmt.Errorf("look for probe results %s: %w", filepath.Join(dir, name), err)
	}
	return answered, nil
}

// writeProbeResults writes results to the file name in dir, through a
// temporary file and a rename, so the server never reads half of them.
func writeProbeResults(dir, name string, results []ProbeResult) error {
	b, err := json.Marshal(results)
	if err != nil {
		return fmt.Errorf("encode probe results: %w", err)
	}
	if err := inDir(dir, func(r *os.Root) error { return writeFile(r, name, b) }); err != nil {
		return fmt.Errorf("write probe results %s: %w", filepath.Join(dir, name), err)
	}
	return nil
}

// pruneProbeResults removes the probe results of every scan but keep. Other
// files in dir stay.
func pruneProbeResults(dir string, keep int64) error {
	kept := strconv.FormatInt(keep, 10) + "-"
	err := inDir(dir, func(r *os.Root) error {
		entries, err := fs.ReadDir(r.FS(), ".")
		if err != nil {
			return err
		}
		for _, e := range entries {
			if !strings.HasSuffix(e.Name(), probeResultExt) || strings.HasPrefix(e.Name(), kept) {
				continue
			}
			if err := r.Remove(e.Name()); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("prune probe results in %s: %w", dir, err)
	}
	return nil
}
