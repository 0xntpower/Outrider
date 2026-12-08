package scan

import (
	"cmp"
	"context"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"time"

	"golang.org/x/net/publicsuffix"

	"outrider/internal/egress"
	"outrider/internal/finding"
	"outrider/internal/platform/torcontrol"
	"outrider/internal/report"
)

// View is a scan as its page shows it: the scan with its runs, and the
// destinations egress refused or could not reach during it, split by what
// they say of the scan's coverage.
//
// Refusals cut it: a refusal of, or a failure to reach, a host and port a
// start URL names, for any reason (a port, plain HTTP in a session scan, an
// address that is not public, a name that does not resolve, unreachable), a
// destination the scope admitted that does not resolve or is not at a public
// address, as an Attack scan's out-of-band server may be, and a start URL that
// redirects out of the scan's scope, whose Reason names that start URL
// (redirectReason). Each means the scanners missed what they were sent to,
// and CoverageWarning says so.
//
// OtherHosts are the rest on the registrable domain of one of the scan's
// hosts: another host of the site, as api.example.com while scanning
// example.com, or a scan's host on a port no start URL names. The site's
// pages load from them, and a start URL on one scans it, so they are a hint
// and never set CoverageWarning. That holds only for a scan whose redirects
// were checked (Scan.RedirectsChecked): in any other, a redirect from
// example.com to www.example.com left nothing but egress's refusal of
// www.example.com, so those refusals cut coverage, as they did in 0.3.0.
//
// ThirdParty are the rest, the hosts of other sites, the fonts, analytics and
// CDN files a page asks for. They are not the site's, so they never set
// CoverageWarning either.
//
// All three are ordered by host, port and reason, and empty, never nil, when
// there are none.
//
// CertificateChanged is set when a certificate the scan saw on a host and port
// differs from those of the latest earlier scan of its site that recorded one
// there, of either route (Store.CertificateChanged), and is false when there
// is nothing to compare. A renewal sets it, and so can a Tor exit that
// intercepts the connection.
//
// Exits are the Tor exits a Tor scan's circuits used, in the order first
// seen, and empty, never nil, for a direct scan. The export leaves them out.
type View struct {
	Scan
	Refusals           []Refused         `json:"refusals"`
	OtherHosts         []Refused         `json:"other_hosts"`
	ThirdParty         []Refused         `json:"third_party"`
	CoverageWarning    bool              `json:"coverage_warning"`
	CertificateChanged bool              `json:"certificate_changed"`
	Exits              []torcontrol.Exit `json:"exits"`
}

// MarkedFinding is one of a scan's findings, marked by the comparison with
// the scan's baseline and by the site's dismissals. New and Unknown are
// finding.Compare's, so at most one holds, and neither without a baseline.
// DismissalReason is the owner's reason, empty when the finding is not
// dismissed or was dismissed without one.
type MarkedFinding struct {
	finding.Stored
	New             bool   `json:"new"`
	Unknown         bool   `json:"unknown"`
	Dismissed       bool   `json:"dismissed"`
	DismissalReason string `json:"dismissal_reason"`
}

// FindingsView is a scan's findings as its page shows them. Findings holds
// every finding, the dismissed ones marked and counted in DismissedCount,
// in finding.Store.ForScan's order. Fixed holds the baseline's findings that
// the scan no longer has, from scanners that completed in both scans, in the
// same order. BaselineScanID names the baseline, and is left out of the JSON
// when HasBaseline is false. BlockedWarning is the scan's, and
// CoverageWarning its View's, set when egress refused or could not reach what
// a start URL names, so a client that reads this view alone never takes a
// blocked scan's empty findings for a clean site, or what a blocked or
// cut-short scan did not find again for fixes. An http:// site that is down
// is one such cut: egress answers each request with its own 502, which a
// scanner takes for an answer, and logs the start URL's host and port as
// unreachable.
type FindingsView struct {
	HasBaseline     bool             `json:"has_baseline"`
	BaselineScanID  int64            `json:"baseline_scan_id,omitzero"`
	Findings        []MarkedFinding  `json:"findings"`
	Fixed           []finding.Stored `json:"fixed"`
	DismissedCount  int              `json:"dismissed_count"`
	BlockedWarning  bool             `json:"blocked_warning"`
	CoverageWarning bool             `json:"coverage_warning"`
}

// View returns the scan with id as its page shows it. A scan that has ended
// has the refusals the worker stored at its end. A queued or running one has
// those the egress of its route has logged so far, and the start URLs'
// redirects out of its scope the worker stored at its start, so the owner sees
// a refused host while the scan still runs. Its exits, and the certificates
// its certificate check compares, are those the worker has stored so far. A
// missing scan is ErrNotFound.
func (s *Service) View(ctx context.Context, id int64) (View, error) {
	sc, err := s.store.Get(ctx, id)
	if err != nil {
		return View{}, fmt.Errorf("view scan %d: %w", id, err)
	}
	cut, otherHosts, thirdParty, err := s.refusalsOf(ctx, sc)
	if err != nil {
		return View{}, fmt.Errorf("view scan %d: %w", id, err)
	}
	exits, err := s.store.Exits(ctx, id)
	if err != nil {
		return View{}, fmt.Errorf("view scan %d: %w", id, err)
	}
	changed, err := s.store.CertificateChanged(ctx, sc)
	if err != nil {
		return View{}, fmt.Errorf("view scan %d: %w", id, err)
	}
	return View{
		Scan: sc, Refusals: cut, OtherHosts: otherHosts, ThirdParty: thirdParty, CoverageWarning: len(cut) > 0,
		CertificateChanged: changed, Exits: exits,
	}, nil
}

// refusalsOf returns sc's refusals split as View splits them (splitRefused):
// those the worker stored at the end of a scan that has ended, and for a
// queued or running one those the egress of its route has logged so far as
// well.
func (s *Service) refusalsOf(ctx context.Context, sc Scan) (cut, otherHosts, thirdParty []Refused, err error) {
	refused, err := s.store.Refusals(ctx, sc.ID)
	if err != nil {
		return nil, nil, nil, err
	}
	if !sc.Status.terminal() {
		live, err := s.liveRefusals(sc)
		if err != nil {
			return nil, nil, nil, err
		}
		refused = sortRefused(append(refused, live...))
	}
	cut, otherHosts, thirdParty = splitRefused(refused, sc)
	return cut, otherHosts, thirdParty, nil
}

// splitRefused splits refused, sc's, as View does: the ones on a host and
// port a start URL names (scopeOf's targets) or about a start URL's redirect
// cut its coverage, the rest on the registrable domain of one of sc's hosts
// are other hosts of the site, or cuts too while sc's redirects are not
// checked, and the rest are other sites' hosts, each in refused's order. A
// host and port that is cut is in neither of the others.
func splitRefused(refused []Refused, sc Scan) (cut, otherHosts, thirdParty []Refused) {
	targets := scopeOf(sc).Targets
	cut, otherHosts, thirdParty = make([]Refused, 0, len(refused)), make([]Refused, 0, len(refused)),
		make([]Refused, 0, len(refused))
	for _, r := range refused {
		target := hostPort(r)
		redirect := slices.ContainsFunc(sc.URLs, func(u string) bool { return r.Reason == redirectReason(u) })
		domain := domainOf(r.Host)
		ours := slices.ContainsFunc(sc.Hosts, func(h string) bool { return domainOf(h) == domain })
		// Egress resolves, and vets the addresses of, only a destination the
		// scope admitted already: a host of the scan or, at Attack, one of
		// nuclei's out-of-band servers. Either failing cuts what the scanners
		// could reach, wherever the host is.
		vetted := r.Reason == egress.ReasonResolve || r.Reason == egress.ReasonPrivate
		switch {
		case redirect || vetted || slices.Contains(targets, target) || ours && !sc.RedirectsChecked:
			cut = append(cut, r)
		case ours:
			otherHosts = append(otherHosts, r)
		default:
			thirdParty = append(thirdParty, r)
		}
	}
	// A scanner that follows a start URL's redirect is refused there too, so
	// a host and port that is cut is listed once, as the cut.
	cutAt := make(map[string]bool, len(cut))
	for _, r := range cut {
		cutAt[hostPort(r)] = true
	}
	listed := func(r Refused) bool { return cutAt[hostPort(r)] }
	return cut, slices.DeleteFunc(otherHosts, listed), slices.DeleteFunc(thirdParty, listed)
}

// hostPort is r's host and port as scopeOf writes a target, the host
// normalized.
func hostPort(r Refused) string {
	return net.JoinHostPort(finding.NormalizeHost(r.Host), strconv.Itoa(r.Port))
}

// domainOf is the registrable domain of host under the public suffix list,
// example.co.uk for img.shop.example.co.uk, which two hosts of one site
// share. An IP address is compared whole, since the list would take its last
// two numbers for a domain. A host the list gives no registrable domain, a
// bare public suffix or a name with no dot, is compared whole too. Case and
// a final dot do not count.
func domainOf(host string) string {
	host = finding.NormalizeHost(host)
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.String()
	}
	domain, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil {
		return host
	}
	return domain
}

// liveRefusals reads what the egress of sc's route has refused so far during
// sc.
func (s *Service) liveRefusals(sc Scan) ([]Refused, error) {
	logged, err := s.lanes[sc.Route].Scope.Refusals(sc.ID)
	if err != nil {
		return nil, fmt.Errorf("read the refusals egress logged: %w", err)
	}
	return refusedOf(logged), nil
}

// refusedOf is what egress logged, once per host, port and reason, in the
// order the store gives refusals: by host, port and reason.
func refusedOf(logged []egress.Refusal) []Refused {
	refused := make([]Refused, 0, len(logged))
	for _, l := range logged {
		refused = append(refused, Refused{Host: l.Host, Port: l.Port, Reason: l.Reason})
	}
	return sortRefused(refused)
}

// sortRefused is refused once per host, port and reason, in the order the
// store gives refusals: by host, port and reason. It sorts refused in place.
func sortRefused(refused []Refused) []Refused {
	slices.SortFunc(refused, func(a, b Refused) int {
		return cmp.Or(cmp.Compare(a.Host, b.Host), cmp.Compare(a.Port, b.Port), cmp.Compare(a.Reason, b.Reason))
	})
	return slices.Compact(refused)
}

// FindingsView returns the findings of the scan with id, marked against its
// baseline (Store.Baseline) by finding.Compare, and against its site's
// dismissals, with the scan's blocked and coverage warnings. A scanner whose
// run did not complete in either scan makes its findings unknown, neither new
// nor fixed (R2). A missing scan is ErrNotFound.
func (s *Service) FindingsView(ctx context.Context, id int64) (FindingsView, error) {
	sc, err := s.store.Get(ctx, id)
	if err != nil {
		return FindingsView{}, fmt.Errorf("findings of scan %d: %w", id, err)
	}
	current, err := s.findings.ForScan(ctx, id)
	if err != nil {
		return FindingsView{}, fmt.Errorf("findings of scan %d: %w", id, err)
	}
	dismissals, err := s.findings.Dismissals(ctx, sc.SiteID)
	if err != nil {
		return FindingsView{}, fmt.Errorf("findings of scan %d: %w", id, err)
	}
	base, before, ok, err := s.baselineOf(ctx, sc)
	if err != nil {
		return FindingsView{}, fmt.Errorf("findings of scan %d: %w", id, err)
	}
	cut, _, _, err := s.refusalsOf(ctx, sc)
	if err != nil {
		return FindingsView{}, fmt.Errorf("findings of scan %d: %w", id, err)
	}
	v := FindingsView{Fixed: []finding.Stored{}, BlockedWarning: sc.BlockedWarning, CoverageWarning: len(cut) > 0}
	var compared finding.Comparison
	if ok {
		v.HasBaseline, v.BaselineScanID = true, base.ID
		compared = finding.Compare(plain(current), completedRuns(sc),
			&finding.Baseline{Findings: plain(before), Completed: completedRuns(base)})
		v.Fixed = fixedOf(before, compared.Fixed)
	}
	v.Findings, v.DismissedCount = mark(current, compared, dismissals)
	return v, nil
}

// Report returns the scan with id as its export shows it, made now by
// Outrider at version: its View less its exits, its site's name as it is now,
// and the findings of its FindingsView less the dismissed ones, which it
// counts. A scan in any state has a report, since the report says when the
// scan has not ended. A missing scan is ErrNotFound.
func (s *Service) Report(ctx context.Context, id int64, version string) (report.Report, error) {
	v, err := s.View(ctx, id)
	if err != nil {
		return report.Report{}, fmt.Errorf("report of scan %d: %w", id, err)
	}
	st, err := s.sites.Get(ctx, v.SiteID)
	if err != nil {
		return report.Report{}, fmt.Errorf("report of scan %d: %w", id, err)
	}
	found, err := s.FindingsView(ctx, id)
	if err != nil {
		return report.Report{}, fmt.Errorf("report of scan %d: %w", id, err)
	}
	return report.Report{
		SiteName:           st.Name,
		URLs:               v.URLs,
		Level:              v.Level.String(),
		Route:              v.Route.String(),
		HasSession:         v.HasSession,
		Status:             v.Status.String(),
		BlockedWarning:     v.BlockedWarning,
		BlockedReason:      v.BlockedReason,
		CertificateChanged: v.CertificateChanged,
		StartedAt:          v.StartedAt,
		FinishedAt:         v.FinishedAt,
		Runs:               reportRuns(v.Runs),
		Findings:           undismissed(found.Findings),
		DismissedCount:     found.DismissedCount,
		Refusals:           reportRefusals(v.Refusals),
		OtherHosts:         reportRefusals(v.OtherHosts),
		ThirdParty:         reportRefusals(v.ThirdParty),
		OutriderVersion:    version,
		GeneratedAt:        time.Now().UTC(),
	}, nil
}

// reportRuns is runs as the report lists them.
func reportRuns(runs []Run) []report.Run {
	out := make([]report.Run, 0, len(runs))
	for i := range runs {
		r := &runs[i]
		out = append(out, report.Run{Scanner: r.Scanner, Version: r.Version, State: r.State.String(), Error: r.Error})
	}
	return out
}

// reportRefusals is refused as the report lists them.
func reportRefusals(refused []Refused) []report.Refusal {
	out := make([]report.Refusal, 0, len(refused))
	for _, r := range refused {
		out = append(out, report.Refusal{Host: r.Host, Port: r.Port, Reason: r.Reason})
	}
	return out
}

// undismissed is the findings the owner has not dismissed, in their order.
func undismissed(marked []MarkedFinding) []finding.Stored {
	out := make([]finding.Stored, 0, len(marked))
	for i := range marked {
		if !marked[i].Dismissed {
			out = append(out, marked[i].Stored)
		}
	}
	return out
}

// baselineOf returns sc's baseline and its findings, and false when sc has
// none.
func (s *Service) baselineOf(ctx context.Context, sc Scan) (base Scan, found []finding.Stored, ok bool, err error) {
	base, ok, err = s.store.Baseline(ctx, sc)
	if err != nil || !ok {
		return Scan{}, nil, false, err
	}
	if found, err = s.findings.ForScan(ctx, base.ID); err != nil {
		return Scan{}, nil, false, fmt.Errorf("findings of the baseline, scan %d: %w", base.ID, err)
	}
	return base, found, true, nil
}

// mark marks each of the scan's findings with c, the comparison with the
// baseline, and with dismissals, the site's, and counts the dismissed ones.
// c's marks are keyed by Finding.Fingerprint, and a dismissal by the
// fingerprint the store gave the finding, which the owner dismissed it by.
func mark(current []finding.Stored, c finding.Comparison, dismissals map[string]finding.Dismissal) ([]MarkedFinding, int) {
	marked := make([]MarkedFinding, 0, len(current))
	dismissed := 0
	for i := range current {
		st := &current[i]
		fp := st.Finding.Fingerprint()
		d, ok := dismissals[st.Fingerprint]
		if ok {
			dismissed++
		}
		marked = append(marked, MarkedFinding{
			Stored: *st, New: c.New[fp], Unknown: c.Unknown[fp], Dismissed: ok, DismissalReason: d.Reason,
		})
	}
	return marked, dismissed
}

// fixedOf is the findings of before that fixed, finding.Compare's answer,
// holds, as the store gave them.
func fixedOf(before []finding.Stored, fixed []finding.Finding) []finding.Stored {
	gone := make(map[string]bool, len(fixed))
	for i := range fixed {
		gone[fixed[i].Fingerprint()] = true
	}
	out := make([]finding.Stored, 0, len(fixed))
	for i := range before {
		if gone[before[i].Finding.Fingerprint()] {
			out = append(out, before[i])
		}
	}
	return out
}

// plain is the findings the store gave, without their ids, for
// finding.Compare.
func plain(stored []finding.Stored) []finding.Finding {
	out := make([]finding.Finding, 0, len(stored))
	for i := range stored {
		out = append(out, stored[i].Finding)
	}
	return out
}

// completedRuns maps each scanner of sc to whether its run completed.
func completedRuns(sc Scan) map[string]bool {
	done := make(map[string]bool, len(sc.Runs))
	for _, r := range sc.Runs {
		done[r.Scanner] = r.State == RunCompleted
	}
	return done
}
