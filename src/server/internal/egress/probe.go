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
// Tor after a retry is Blocked, with Reason "no answer through Tor", and in
// direct mode with Reason "no answer". Status is the answer's, 0 for none.
type ProbeResult struct {
	URL     string `json:"url"`
	Blocked bool   `json:"blocked"`
	Status  int    `json:"status,omitempty"`
	Reason  string `json:"reason,omitempty"`
}

// ProbeFileName is the probe request's name, in the scope file's directory.
const ProbeFileName = "probe.json"

const (
	// probeResultExt ends the name of every probe result file.
	probeResultExt = ".probe.json"
	// maxProbeFileSize caps a read of a probe request or its results. A site
	// has at most 20 start URLs.
	maxProbeFileSize = 1 << 20
	// probeAttemptTimeout bounds one attempt at one URL, from the dial, which
	// may wait for Tor to build a circuit, to the last byte read.
	probeAttemptTimeout = 45 * time.Second
	// maxProbeBody is as much of an answer's body as a probe reads.
	maxProbeBody = 256 << 10
	// probeParallel is how many URLs are probed at once.
	probeParallel = 4
	// probeUserAgent is a desktop Firefox ESR's, as Tor Browser sends, so the
	// site answers the probe as it answers a visitor.
	probeUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:140.0) Gecko/20100101 Firefox/140.0"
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
// check of a start URL that redirects to another site. The probe is the same
// in both, and only its dial differs: in Tor mode it goes through Tor with the
// scope's Isolation as the user name and "probe", or "probe-retry" for the one
// retry, as the password, and in direct mode to the host's vetted addresses.
// A probe is a plain GET with a browser's User-Agent and Accept: text/html,
// which follows no redirect and reads at most 256 KiB of the body, four URLs
// at a time. A URL the scope does not admit is left out of the results.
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
	results, err := p.probeURLs(ctx, s, req.URLs)
	if err != nil {
		return fmt.Errorf("probe the %s URLs of scan %d: %w", req.Round, req.ScanID, err)
	}
	// Shutdown may have cut the probes short, and their verdicts then say
	// nothing of the site, so the request stays unanswered for the next start.
	if ctx.Err() == nil {
		p.saveProbeResults(ctx, req, results)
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
// and returns their verdicts in the order of urls. Its error is a probe's
// panic.
func (p *Proxy) probeURLs(ctx context.Context, s Scope, urls []string) ([]ProbeResult, error) {
	admitted := p.admittedURLs(ctx, s, urls)
	results := make([]ProbeResult, len(admitted))
	next := make(chan int, len(admitted))
	for i := range admitted {
		next <- i
	}
	close(next)
	workers := make([]<-chan error, 0, probeParallel)
	for range min(probeParallel, len(admitted)) {
		workers = append(workers, safego.Go(func() error {
			for i := range next {
				results[i] = p.probe(ctx, s, admitted[i])
			}
			return nil
		}))
	}
	errs := make([]error, 0, len(workers))
	for _, w := range workers {
		errs = append(errs, <-w)
	}
	return results, errors.Join(errs...)
}

// admittedURLs returns the urls the scope admits in the proxy's mode, and logs
// each one it leaves out.
func (p *Proxy) admittedURLs(ctx context.Context, s Scope, urls []string) []string {
	admitted := make([]string, 0, len(urls))
	for _, raw := range urls {
		d, err := probeDestination(raw)
		if err != nil {
			p.Logger.WarnContext(ctx, "not probing a start URL egress cannot fetch", "scan_id", s.ScanID, "url", raw, "error", err)
			continue
		}
		if ok, reason := p.admits(s, d); !ok {
			p.Logger.WarnContext(ctx, "not probing a start URL the scope does not admit", "scan_id", s.ScanID, "url", raw,
				"reason", reason)
			continue
		}
		admitted = append(admitted, raw)
	}
	return admitted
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
// attempt gets no answer, and judges the answer.
func (p *Proxy) probe(ctx context.Context, s Scope, rawURL string) ProbeResult {
	for _, password := range probePasswords {
		status, header, body, err := p.fetchProbe(ctx, s, password, rawURL)
		if err != nil {
			p.Logger.WarnContext(ctx, "a probe got no answer", "scan_id", s.ScanID, "url", rawURL, "error", err)
			continue
		}
		blocked, why := ClassifyBlock(status, header, body)
		p.Logger.InfoContext(ctx, "probe answered", "scan_id", s.ScanID, "url", rawURL, "status", status,
			"blocked", blocked, "reason", why)
		return ProbeResult{URL: rawURL, Blocked: blocked, Status: status, Reason: why}
	}
	reason := "no answer"
	if p.torMode() {
		reason = "no answer through Tor"
	}
	return ProbeResult{URL: rawURL, Blocked: true, Reason: reason}
}

// fetchProbe makes one attempt at rawURL under s, dialing as password's
// attempt does, and returns the answer's status, header and the first
// maxProbeBody bytes of its body.
func (p *Proxy) fetchProbe(ctx context.Context, s Scope, password, rawURL string) (int, http.Header, []byte, error) {
	ctx, cancel := context.WithTimeout(ctx, probeAttemptTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, http.NoBody)
	if err != nil {
		return 0, nil, nil, fmt.Errorf("probe request for %s: %w", rawURL, err)
	}
	req.Header.Set("User-Agent", probeUserAgent)
	req.Header.Set("Accept", "text/html")
	transport := &http.Transport{
		DialContext: p.probeDial(s, password),
		// The probe asks whether the site answers, not how well it does TLS.
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10}, //nolint:gosec,forbidigo // the verdict feeds no finding, and the certificate and protocol check is testssl.sh's
		// A connection of its own, so the retry dials again.
		DisableKeepAlives: true,
	}
	// A Transport never follows a redirect, only a Client does.
	resp, err := transport.RoundTrip(req)
	if err != nil {
		return 0, nil, nil, fmt.Errorf("probe %s: %w", rawURL, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxProbeBody))
	if err != nil {
		return 0, nil, nil, fmt.Errorf("read the answer of %s: %w", rawURL, err)
	}
	return resp.StatusCode, resp.Header, body, nil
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
