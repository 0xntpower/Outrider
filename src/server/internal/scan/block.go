package scan

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"outrider/internal/egress"
	"outrider/internal/finding"
	"outrider/internal/scanner/job"
)

// A run's answers read as blocked when walls make blockShare percent or more
// of at least minShareAnswers of them. A WAF that trips blocks every request
// after it, while a site's own forbidden paths rarely make half of what a
// crawler or a wordlist meets: about 19 percent of ZAP's and feroxbuster's
// answers on the test target. Fewer answers are too few to judge by their
// share, unless every one was a wall and a probe found a start URL answering
// with a wall's status (shareParts). A run's requests read as blocked too when
// blockShare percent or more of at least minShareAnswers of them got no answer.
const (
	blockShare      = 50
	minShareAnswers = 50
)

// reasonEndProbe is the part of a Tor scan's blocked reason when egress could
// not answer its end probe, which is no evidence that nothing was blocked.
const reasonEndProbe = "Outrider could not probe the site through Tor as the scan ended, so a block may have gone unseen."

// wallStatuses are the statuses a wall answers with. A start URL whose probe
// got one is behind a wall, though a bare 403 is no block to the probe.
var wallStatuses = []int{http.StatusForbidden, http.StatusTooManyRequests, http.StatusServiceUnavailable}

// startProbe probes the scan's start URLs through its lane's egress, once its
// scope is published and before any job. On both routes a scan without a
// session keeps each start URL that redirects out of its scope as a cut of its
// coverage (saveRedirects, Plan A R28). A direct scan none of whose start URLs
// egress could reach is a failure with what egress found of their hosts (R28,
// unreached, noAnswerReason), which is its blocked reason too, since its
// scanners would only retry against egress until their deadlines. A direct scan judges
// nothing else, and a probe that fails leaves it to run. A Tor scan whose
// probe fails is a failure with reasonProbe. Every start URL blocked is a
// failure with reasonBlockedAtStart, or reasonNoAnswerAtStart when none
// answered at all, which is its blocked reason too, and some blocked is a
// blocked reason recorded at once, so the scan's page shows it while the scan
// runs. A worker that stopped is errStopping, and a scan that vanished
// errVanished.
func (s *Service) startProbe(ctx context.Context, r *running) error {
	results, err := s.probe(ctx, r, egress.ProbeStart)
	tor := r.scan.Route == RouteTor
	switch {
	case ctx.Err() != nil:
		return errStopping
	case err != nil && tor:
		return &failure{reason: reasonProbe, err: err}
	case err != nil:
		slog.WarnContext(ctx, "cannot probe the start URLs for redirects out of the scan's scope, so the scan runs without that check",
			"scan_id", r.scan.ID, "error", err)
		return nil
	}
	r.noteWalls(results)
	if !tor && unreached(r.scan.URLs, results) {
		reason := noAnswerReason(results)
		r.blocked = append(r.blocked, reason)
		return &failure{reason: reason, err: errNoAnswerAtStart}
	}
	// A probe carries no session, and a scan with one sends it with every
	// request, so a start URL that sends a visitor without it to a login page
	// says nothing of where the scanners go.
	if !r.scan.HasSession {
		if err := s.saveRedirects(ctx, r, results); err != nil {
			return err
		}
	}
	if !tor {
		return nil
	}
	blocked := blockedURLs(r.scan.URLs, results)
	switch len(blocked) {
	case 0:
		return nil
	case len(r.scan.URLs):
		reason := reasonBlockedAtStart
		if !anyAnswered(r.scan.URLs, results) {
			reason = reasonNoAnswerAtStart
		}
		r.blocked = append(r.blocked, reason)
		return &failure{reason: reason, err: errBlockedAtStart}
	}
	r.blocked = append(r.blocked, "Blocked through Tor at the start: "+strings.Join(blocked, ", ")+".")
	return s.recordBlocked(ctx, r)
}

// endProbe probes a Tor scan's start URLs again as it ends, while its scope
// still names it, since a site can start blocking Tor mid-scan, a block the
// scan itself set off may show on no run's answers, and Tor can stop. Each
// blocked URL adds to the scan's blocked reason, and so does a probe that
// failed. A stop of the worker meanwhile adds nothing.
func (s *Service) endProbe(ctx context.Context, r *running) {
	results, err := s.probe(ctx, r, egress.ProbeEnd)
	switch {
	case ctx.Err() != nil:
		return
	case err != nil:
		slog.WarnContext(ctx, "cannot probe the start URLs as the scan ends", "scan_id", r.scan.ID, "error", err)
		r.blocked = append(r.blocked, reasonEndProbe)
		return
	}
	r.noteWalls(results)
	if blocked := blockedURLs(r.scan.URLs, results); len(blocked) > 0 {
		r.blocked = append(r.blocked, "Blocked through Tor at the end: "+strings.Join(blocked, ", ")+".")
	}
}

// probe probes the scan's start URLs in round through its lane's egress, and
// waits at most ProbeWait for the results.
func (s *Service) probe(ctx context.Context, r *running, round egress.ProbeRound) ([]egress.ProbeResult, error) {
	ctx, cancel := context.WithTimeout(ctx, s.cfg.ProbeWait)
	defer cancel()
	slog.InfoContext(ctx, "probing the start URLs", "scan_id", r.scan.ID, "round", string(round), "urls", len(r.scan.URLs))
	results, err := s.lanes[r.scan.Route].Probe.Probe(ctx, r.scan.ID, round, r.scan.URLs)
	if err != nil {
		return nil, fmt.Errorf("probe the %s URLs of scan %d: %w", round, r.scan.ID, err)
	}
	return results, nil
}

// recordBlocked records the blocked reason found so far, so the scan's page
// shows it while the scan runs. A scan that vanished is errVanished. Any other
// failure is logged and passed over, since the scan's end records the whole
// reason again.
func (s *Service) recordBlocked(ctx context.Context, r *running) error {
	err := s.store.SetBlocked(ctx, r.scan.ID, strings.Join(r.blocked, " "))
	switch {
	case errors.Is(err, ErrNotFound):
		return errVanished
	case err != nil:
		slog.WarnContext(ctx, "cannot record why the scan reads as blocked, its end tries again", "scan_id", r.scan.ID,
			"error", err)
	}
	return nil
}

// saveRedirects keeps the start URLs' redirects out of the scan's scope among
// results for the scan's end, and stores them at once, so the scan's page
// lists them while it runs. Once they are stored, and every start URL
// answered, so none can hide a redirect, it marks the scan's redirects
// checked (R29), and the scan's view lists the site's other hosts as a hint.
// A scan that vanished is errVanished. Any other failure is logged and passed
// over, since the end stores the redirects again, and a scan whose redirects
// are not marked checked keeps 0.3.0's rule, in which the site's other hosts
// cut coverage.
func (s *Service) saveRedirects(ctx context.Context, r *running, results []egress.ProbeResult) error {
	r.redirects = outOfScopeRedirects(r.scan, results)
	if len(r.redirects) > 0 {
		slog.InfoContext(ctx, "start URLs redirect out of the scan's scope", "scan_id", r.scan.ID, "redirects", len(r.redirects))
		err := s.store.SaveRefusals(ctx, r.scan.ID, r.redirects)
		switch {
		case errors.Is(err, ErrNotFound):
			return errVanished
		case err != nil:
			slog.WarnContext(ctx, "cannot store the start URLs' redirects out of the scan's scope, the scan's end tries again",
				"scan_id", r.scan.ID, "error", err)
			return nil
		}
	}
	if !allAnswered(r.scan.URLs, results) {
		return nil
	}
	err := s.store.SetRedirectsChecked(ctx, r.scan.ID)
	switch {
	case errors.Is(err, ErrNotFound):
		return errVanished
	case err != nil:
		slog.WarnContext(ctx, "cannot record that the start URLs' redirects were checked, so the site's other hosts cut coverage",
			"scan_id", r.scan.ID, "error", err)
	}
	return nil
}

// outOfScopeRedirects are the redirects among results that lead one of sc's
// start URLs out of its scope, as refusals that cut its coverage: a start URL
// whose Location names a host and port sc's scope does not admit (scopeOf),
// which is where the probe stopped. That is a host of another site, another
// host of the site, as www.example.com while scanning example.com, a port no
// start URL names, or a host that is not ASCII, which no stored host is and
// which may spell a look-alike of one. Each names the host, the port the
// Location names or its scheme implies, 0 for another scheme, and the start
// URL (redirectReason). A Location without a host leads to no site, and one
// the scope admits is a page the probe followed.
func outOfScopeRedirects(sc Scan, results []egress.ProbeResult) []Refused {
	scope := scopeOf(sc)
	var out []Refused
	for _, res := range results {
		if res.Location == "" || !slices.Contains(sc.URLs, res.URL) {
			continue
		}
		u, err := url.Parse(res.Location)
		if err != nil || u.Hostname() == "" {
			continue
		}
		host := finding.NormalizeHost(u.Hostname())
		// A port url.Parse accepted is digits. A Location that names no port,
		// on a scheme schemePorts has no port for, leaves none, and the
		// refusal names 0.
		port := 0
		if p, err := strconv.Atoi(cmp.Or(u.Port(), schemePorts[u.Scheme])); err == nil {
			port = p
		}
		if admitted, _ := scope.Admits(host, port, u.Scheme == "http"); admitted {
			continue
		}
		out = append(out, Refused{Host: host, Port: port, Reason: redirectReason(res.URL)})
	}
	return out
}

// redirectReason is the Reason of the refusal that records start URL u's
// redirect out of the scan's scope. It names u, which is how View tells such
// a cut from what egress logged.
func redirectReason(u string) string {
	return "the start URL " + u + " redirects to this host"
}

// unreached reports whether results say that egress could not reach any of
// urls at the network level: each got no answer, with a name that does not
// resolve, an address that is not public or a host no dial reached as its
// reason (egress.ProbeResult). A host that took the connection and gave the
// probe no answer may still answer the scanners, as a server whose TLS only
// testssl and ZAP speak does (R30).
func unreached(urls []string, results []egress.ProbeResult) bool {
	network := []string{egress.ReasonResolve, egress.ReasonPrivate, egress.ReasonUnreachable}
	return !slices.ContainsFunc(urls, func(u string) bool {
		return !slices.ContainsFunc(results, func(res egress.ProbeResult) bool {
			return res.URL == u && res.Status == 0 && slices.Contains(network, res.Reason)
		})
	})
}

// noAnswerReason is why a direct scan egress could reach none of whose start
// URLs fails (unreached): that no start URL answered, then for each start
// URL's host, once, in the order of results, what egress found of it, from
// the probe's reason.
func noAnswerReason(results []egress.ProbeResult) string {
	whys := make([]string, 0, len(results))
	seen := make(map[string]bool, len(results))
	for _, res := range results {
		u, err := url.Parse(res.URL)
		if err != nil || seen[u.Hostname()] {
			continue
		}
		seen[u.Hostname()] = true
		whys = append(whys, whyNoAnswer(u.Hostname(), res.Reason))
	}
	return "No start URL answered: " + strings.Join(whys, " ")
}

// whyNoAnswer says, as a sentence, why egress could not reach host, from
// reason, the probe's, one of those unreached counts.
func whyNoAnswer(host, reason string) string {
	switch reason {
	case egress.ReasonPrivate:
		if _, err := netip.ParseAddr(host); err == nil {
			return "Outrider scans public addresses only, and " + host + " is not public."
		}
		return "Outrider scans public addresses only, and " + host + " is at an address that is not public."
	case egress.ReasonResolve:
		return host + " could not be resolved."
	}
	return host + " could not be reached."
}

// allAnswered reports whether results hold an answer to every one of urls
// that is no wall: not judged blocked, and not a wall's status, since a wall's
// page hides where the site would have sent the probe.
func allAnswered(urls []string, results []egress.ProbeResult) bool {
	return !slices.ContainsFunc(urls, func(u string) bool {
		return !slices.ContainsFunc(results, func(res egress.ProbeResult) bool {
			return res.URL == u && res.Status != 0 && !res.Blocked && !slices.Contains(wallStatuses, res.Status)
		})
	})
}

// anyAnswered reports whether results hold an answer to one of urls. A URL
// that got no answer through Tor after the retry has no status.
func anyAnswered(urls []string, results []egress.ProbeResult) bool {
	return slices.ContainsFunc(results, func(res egress.ProbeResult) bool {
		return res.Status != 0 && slices.Contains(urls, res.URL)
	})
}

// blockedURLs are the start URLs, urls, that results judge blocked, in the
// order of urls.
func blockedURLs(urls []string, results []egress.ProbeResult) []string {
	var blocked []string
	for _, u := range urls {
		if slices.ContainsFunc(results, func(res egress.ProbeResult) bool { return res.URL == u && res.Blocked }) {
			blocked = append(blocked, u)
		}
	}
	return blocked
}

// noteWalls sets r.walled when results hold a start URL's answer with a
// wall's status.
func (r *running) noteWalls(results []egress.ProbeResult) {
	for _, res := range results {
		if slices.Contains(r.scan.URLs, res.URL) && slices.Contains(wallStatuses, res.Status) {
			r.walled = true
		}
	}
}

// answersOf is what st, a run's final status, counts of the run's answers, and
// nil when it counts none. The wall counts (Total, Blocked) and the request
// counts (Requests, Unanswered) are judged apart, so a bad pair never takes
// the other's evidence with it. A pair that cannot be, below zero, with more
// walls than answers or more unanswered requests than requests, or too many
// to take a share of, is logged and counts as zero: no evidence either way.
func answersOf(ctx context.Context, id int64, scanner string, st job.Status) *job.Answers {
	if st.Observed == nil || st.Observed.Answers == nil {
		return nil
	}
	a := *st.Observed.Answers
	if a.Blocked < 0 || a.Blocked > a.Total || a.Total > math.MaxInt/100 {
		slog.WarnContext(ctx, "the scanner's counts of its answers cannot be right, so they are no evidence",
			"scan_id", id, "scanner", scanner, "total", a.Total, "blocked", a.Blocked)
		a.Total, a.Blocked = 0, 0
	}
	if a.Unanswered < 0 || a.Unanswered > a.Requests || a.Requests > math.MaxInt/100 {
		slog.WarnContext(ctx, "the scanner's counts of its requests cannot be right, so they are no evidence",
			"scan_id", id, "scanner", scanner, "requests", a.Requests, "unanswered", a.Unanswered)
		a.Requests, a.Unanswered = 0, 0
	}
	return &a
}

// shareParts are the parts of the blocked reason for the runs whose answers
// were walls at blockShare percent or more (mostlyWalls), and for the runs
// that got no answer to blockShare percent or more of at least
// minShareAnswers requests, as a site that stopped answering or an egress
// that died leaves, in the runs' order, a run's walls before its unanswered
// requests. A run that counted no answers, or too few, is no evidence either
// way, never a clean verdict: the probes judge what its counts cannot.
func (r *running) shareParts() []string {
	var parts []string
	for _, t := range r.tasks {
		a := t.answers
		if a == nil {
			continue
		}
		if r.mostlyWalls(a) {
			parts = append(parts, t.run.Scanner+" met a challenge or a wall status in "+strconv.Itoa(a.Blocked*100/a.Total)+
				"% of its "+strconv.Itoa(a.Total)+" answers.")
		}
		if a.Requests >= minShareAnswers && a.Unanswered*100 >= blockShare*a.Requests {
			parts = append(parts, t.run.Scanner+" got no answer to "+strconv.Itoa(a.Unanswered*100/a.Requests)+
				"% of its "+strconv.Itoa(a.Requests)+" requests.")
		}
	}
	return parts
}

// mostlyWalls reports whether walls made blockShare percent or more of a's
// answers: of at least minShareAnswers answers, or of any number when every
// one was a wall and a probe found a start URL answering with a wall's
// status.
func (r *running) mostlyWalls(a *job.Answers) bool {
	if a.Total == 0 || a.Blocked*100 < blockShare*a.Total {
		return false
	}
	return a.Total >= minShareAnswers || (a.Blocked >= a.Total && r.walled)
}
