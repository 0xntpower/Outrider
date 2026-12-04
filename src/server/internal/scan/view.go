package scan

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"time"

	"outrider/internal/egress"
	"outrider/internal/finding"
	"outrider/internal/report"
)

// View is a scan as its page shows it: the scan with its runs, and the
// destinations egress refused or could not reach during it. Egress refuses
// every host the owner did not name, a redirect's target among them, so any
// refusal means the scanners missed part of what the site serves, as does a
// host it could not reach, and CoverageWarning says so.
// Refusals are ordered by host, port and reason, and empty, never nil, when
// there are none.
type View struct {
	Scan
	Refusals        []Refused `json:"refusals"`
	CoverageWarning bool      `json:"coverage_warning"`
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
// when HasBaseline is false.
type FindingsView struct {
	HasBaseline    bool             `json:"has_baseline"`
	BaselineScanID int64            `json:"baseline_scan_id,omitzero"`
	Findings       []MarkedFinding  `json:"findings"`
	Fixed          []finding.Stored `json:"fixed"`
	DismissedCount int              `json:"dismissed_count"`
}

// View returns the scan with id as its page shows it. A scan that has ended
// has the refusals the worker stored at its end. A queued or running one has
// those egress has logged so far, so the owner sees a refused host while the
// scan still runs. A missing scan is ErrNotFound.
func (s *Service) View(ctx context.Context, id int64) (View, error) {
	sc, err := s.store.Get(ctx, id)
	if err != nil {
		return View{}, fmt.Errorf("view scan %d: %w", id, err)
	}
	var refused []Refused
	if sc.Status.terminal() {
		refused, err = s.store.Refusals(ctx, id)
	} else {
		refused, err = s.liveRefusals(id)
	}
	if err != nil {
		return View{}, fmt.Errorf("view scan %d: %w", id, err)
	}
	return View{Scan: sc, Refusals: refused, CoverageWarning: len(refused) > 0}, nil
}

// liveRefusals reads what egress has refused so far during the scan with id.
func (s *Service) liveRefusals(id int64) ([]Refused, error) {
	logged, err := s.scope.Refusals(id)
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
	slices.SortFunc(refused, func(a, b Refused) int {
		return cmp.Or(cmp.Compare(a.Host, b.Host), cmp.Compare(a.Port, b.Port), cmp.Compare(a.Reason, b.Reason))
	})
	return slices.Compact(refused)
}

// FindingsView returns the findings of the scan with id, marked against its
// baseline (Store.Baseline) by finding.Compare, and against its site's
// dismissals. A scanner whose run did not complete in either scan makes its
// findings unknown, neither new nor fixed (R2). A missing scan is
// ErrNotFound.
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
	v := FindingsView{Fixed: []finding.Stored{}}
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
// Outrider at version: its View, its site's name as it is now, and the
// findings of its FindingsView less the dismissed ones, which it counts. A
// scan in any state has a report, since the report says when the scan has
// not ended. A missing scan is ErrNotFound.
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
		SiteName:        st.Name,
		URLs:            v.URLs,
		Level:           v.Level.String(),
		HasSession:      v.HasSession,
		Status:          v.Status.String(),
		StartedAt:       v.StartedAt,
		FinishedAt:      v.FinishedAt,
		Runs:            reportRuns(v.Runs),
		Findings:        undismissed(found.Findings),
		DismissedCount:  found.DismissedCount,
		Refusals:        reportRefusals(v.Refusals),
		CoverageWarning: v.CoverageWarning,
		OutriderVersion: version,
		GeneratedAt:     time.Now().UTC(),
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
