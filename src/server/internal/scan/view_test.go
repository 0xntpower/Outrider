package scan_test

import (
	"maps"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/synctest"

	"outrider/internal/egress"
	"outrider/internal/finding"
	"outrider/internal/platform/torcontrol"
	"outrider/internal/scan"
	"outrider/internal/scanner/feroxbuster"
	"outrider/internal/scanner/job"
	"outrider/internal/scanner/nuclei"
	"outrider/internal/scanner/testssl"
	"outrider/internal/scanner/zap"
	"outrider/internal/site"
)

// The views' JSON as a client reads it, declared here rather than taken from
// package scan, so a renamed field fails these tests.
type (
	refusedJSON struct {
		Host   string `json:"host"`
		Port   int    `json:"port"`
		Reason string `json:"reason"`
	}
	exitJSON struct {
		Fingerprint string `json:"fingerprint"`
		Nickname    string `json:"nickname"`
		Address     string `json:"address"`
	}
	viewJSON struct {
		ID                 int64         `json:"id"`
		Status             string        `json:"status"`
		Error              string        `json:"error"`
		BlockedWarning     bool          `json:"blocked_warning"`
		BlockedReason      string        `json:"blocked_reason"`
		Refusals           []refusedJSON `json:"refusals"`
		ThirdParty         []refusedJSON `json:"third_party"`
		CoverageWarning    bool          `json:"coverage_warning"`
		CertificateChanged bool          `json:"certificate_changed"`
		Exits              []exitJSON    `json:"exits"`
	}
	markedJSON struct {
		ID              int64  `json:"id"`
		Fingerprint     string `json:"fingerprint"`
		Scanner         string `json:"scanner"`
		RuleID          string `json:"rule_id"`
		New             bool   `json:"new"`
		Unknown         bool   `json:"unknown"`
		Dismissed       bool   `json:"dismissed"`
		DismissalReason string `json:"dismissal_reason"`
	}
	findingsJSON struct {
		HasBaseline     bool             `json:"has_baseline"`
		BaselineScanID  int64            `json:"baseline_scan_id"`
		Findings        []markedJSON     `json:"findings"`
		Fixed           []finding.Stored `json:"fixed"`
		DismissedCount  int              `json:"dismissed_count"`
		BlockedWarning  bool             `json:"blocked_warning"`
		CoverageWarning bool             `json:"coverage_warning"`
	}
)

func (a api) view(id int64) viewJSON {
	a.t.Helper()
	rec := a.do(http.MethodGet, scanPath(id), "")
	for _, key := range []string{
		`"refusals":`, `"third_party":`, `"coverage_warning":`, `"certificate_changed":`, `"exits":`, `"blocked_warning":`,
		`"blocked_reason":`,
	} {
		if !strings.Contains(rec.Body.String(), key) {
			a.t.Fatalf("scan view %s has no %s", rec.Body.String(), key)
		}
	}
	return decode[viewJSON](a.t, rec, http.StatusOK)
}

// exitsJSON is exits as the view's JSON lists them.
func exitsJSON(exits ...torcontrol.Exit) []exitJSON {
	out := make([]exitJSON, 0, len(exits))
	for _, e := range exits {
		out = append(out, exitJSON{Fingerprint: e.Fingerprint, Nickname: e.Nickname, Address: e.Address})
	}
	return out
}

func TestScanViewWarnsWhenEgressRefused(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		f.runWorker()
		a := f.api()
		shop := f.site("Shop", "https://example.com/")
		sc := f.start(shop.ID, job.Safe, false, nil)

		if v := a.view(sc.ID); v.Status != "running" || v.Refusals == nil || len(v.Refusals) != 0 ||
			v.ThirdParty == nil || len(v.ThirdParty) != 0 || v.CoverageWarning {
			t.Fatalf("a running scan egress refused nothing for = %+v, want empty lists and no warning", v)
		}

		// The start URL redirects to a host the owner did not name, and egress
		// refuses it while the scan runs, as it does the CDN the page loads a
		// file from. Egress logs a refusal once per scan until it restarts, so
		// the log can repeat one. Another scan's refusal is not this one's.
		out := egress.ReasonOutOfScope
		f.scope.refuse(
			egress.Refusal{ScanID: sc.ID, Host: "www.example.com", Port: 443, Reason: out},
			egress.Refusal{ScanID: sc.ID, Host: "cdn.example.net", Port: 443, Reason: out},
			egress.Refusal{ScanID: sc.ID, Host: "www.example.com", Port: 80, Reason: out},
			egress.Refusal{ScanID: sc.ID, Host: "www.example.com", Port: 443, Reason: out},
			egress.Refusal{ScanID: sc.ID + 1, Host: "other.example", Port: 443, Reason: out},
		)
		want := []refusedJSON{
			{Host: "www.example.com", Port: 80, Reason: out},
			{Host: "www.example.com", Port: 443, Reason: out},
		}
		wantOther := []refusedJSON{{Host: "cdn.example.net", Port: 443, Reason: out}}
		if v := a.view(sc.ID); !v.CoverageWarning || !reflect.DeepEqual(v.Refusals, want) || !reflect.DeepEqual(v.ThirdParty, wantOther) {
			t.Fatalf("while running, the view = %+v, want the warning, refusals %+v and third party %+v", v, want, wantOther)
		}

		f.endAll(job.Completed, "")
		f.advance(poll)
		// Once the scan has ended its refusals are the stored ones, split the
		// same way, so what egress's log holds later changes nothing.
		f.scope.refuse(egress.Refusal{ScanID: sc.ID, Host: "late.example", Port: 443, Reason: out})
		v := a.view(sc.ID)
		if v.Status != "completed" || !v.CoverageWarning || !reflect.DeepEqual(v.Refusals, want) || !reflect.DeepEqual(v.ThirdParty, wantOther) {
			t.Fatalf("once ended, the view = %+v, want completed with the warning, refusals %+v and third party %+v", v, want, wantOther)
		}
	})
}

// A Tor scan's refusals are the Tor egress's, while it runs and at its end.
// What the direct egress logged under the same scan id, which it never should,
// is not the scan's.
func TestRefusalsComeFromTheScansLane(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		f.runWorker()
		a := f.api()
		sc := f.startOn(scan.RouteTor, f.site("Shop", "https://example.com/").ID, job.Safe, false, nil)
		f.torScope.refuse(egress.Refusal{ScanID: sc.ID, Host: "example.com", Port: 8443, Reason: egress.ReasonPort})
		f.scope.refuse(egress.Refusal{ScanID: sc.ID, Host: "example.com", Port: 80, Reason: egress.ReasonNoScan})
		want := []refusedJSON{{Host: "example.com", Port: 8443, Reason: egress.ReasonPort}}
		if v := a.view(sc.ID); !reflect.DeepEqual(v.Refusals, want) {
			t.Fatalf("while running, the refusals = %+v, want the Tor egress's %+v", v.Refusals, want)
		}
		f.endAll(job.Completed, "")
		f.advance(poll)
		if v := a.view(sc.ID); v.Status != "completed" || !reflect.DeepEqual(v.Refusals, want) {
			t.Fatalf("once ended, the view = %+v, want the Tor egress's refusals %+v stored", v, want)
		}
	})
}

// Pages load fonts, analytics and CDN files from other sites, which egress
// refuses as out of scope. Those are not the site's, so they are listed apart
// and never warn. A refusal cuts coverage when it is about the site itself:
// any reason but out of scope, or an out-of-scope host on the registrable
// domain of one of the scan's hosts, under the public suffix list. An IP
// address has no such domain and is compared whole.
func TestCoverageCountsOnlyTheSitesOwnDomain(t *testing.T) {
	const out = egress.ReasonOutOfScope
	cases := []struct {
		name, url, host string
		port            int
		reason          string
		cuts            bool
	}{
		{"another site's stylesheet", "https://example.com/", "static.third-party.invalid", 443, out, false},
		{"the site's own subdomain", "https://example.com/", "www.example.com", 443, out, true},
		{"the site's subdomain in capitals with a final dot", "https://example.com/", "WWW.Example.COM.", 443, out, true},
		{"the site's host on a port egress refuses", "https://example.com/", "example.com", 8443, egress.ReasonPort, true},
		{"the site's host unreachable", "https://example.com/", "example.com", 443, egress.ReasonUnreachable, true},
		{"another site's host at an address that is not public", "https://example.com/", "cdn.example.net", 443, egress.ReasonPrivate, true},
		{"another domain under the same public suffix", "https://shop.example.co.uk/", "cdn.other.co.uk", 443, out, false},
		{"a sibling under the site's registrable domain", "https://shop.example.co.uk/", "cdn.example.co.uk", 443, out, true},
		{"a name under the scan's host", "https://shop.example.co.uk/", "img.shop.example.co.uk", 443, out, true},
		{"another IP address", "https://203.0.113.5/", "203.0.113.6", 443, out, false},
		{"an IP address sharing the last two octets", "https://203.0.113.5/", "10.0.113.5", 443, out, false},
		{"the scan's IP address on another port", "https://203.0.113.5/", "203.0.113.5", 8443, egress.ReasonPort, true},
		{"another IPv6 address", "https://[2001:db8::1]/", "2001:db8::2", 443, out, false},
		{"another site while scanning a name with no dot", "https://testtarget/", "static.third-party.invalid", 443, out, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			sc := running(t, f, f.site("Site", tc.url), names)
			f.scope.refuse(egress.Refusal{ScanID: sc.ID, Host: tc.host, Port: tc.port, Reason: tc.reason})
			refused := []refusedJSON{{Host: tc.host, Port: tc.port, Reason: tc.reason}}
			wantCut, wantOther := refused, []refusedJSON{}
			if !tc.cuts {
				wantCut, wantOther = []refusedJSON{}, refused
			}
			v := f.api().view(sc.ID)
			if v.CoverageWarning != tc.cuts || !reflect.DeepEqual(v.Refusals, wantCut) || !reflect.DeepEqual(v.ThirdParty, wantOther) {
				t.Fatalf("scanning %s, %s refused for %q gives %+v, want warning %v, refusals %+v and third party %+v",
					tc.url, tc.host, tc.reason, v, tc.cuts, wantCut, wantOther)
			}
		})
	}

	// A site's start URLs may lie on more than one registrable domain, and
	// each is the site's own, the second's as much as the first's.
	t.Run("a site on two domains", func(t *testing.T) {
		f := newFixture(t)
		sc := running(t, f, f.site("Site", "https://example.com/", "https://shop.example.org/"), names)
		f.scope.refuse(
			egress.Refusal{ScanID: sc.ID, Host: "www.example.org", Port: 443, Reason: out},
			egress.Refusal{ScanID: sc.ID, Host: "cdn.other.net", Port: 443, Reason: out},
		)
		wantCut := []refusedJSON{{Host: "www.example.org", Port: 443, Reason: out}}
		wantOther := []refusedJSON{{Host: "cdn.other.net", Port: 443, Reason: out}}
		v := f.api().view(sc.ID)
		if !v.CoverageWarning || !reflect.DeepEqual(v.Refusals, wantCut) || !reflect.DeepEqual(v.ThirdParty, wantOther) {
			t.Fatalf("scanning example.com and shop.example.org gives %+v, want the warning, refusals %+v and third party %+v",
				v, wantCut, wantOther)
		}
	})
}

// ran is a completed scan of the site, stored as the worker would leave it:
// a run of each scanner runs names, ended in its state there, and found saved
// as its findings.
func ran(t *testing.T, f *fixture, st site.Site, runs map[string]scan.RunState, found ...finding.Finding) scan.Scan {
	t.Helper()
	sc := running(t, f, st, slices.Sorted(maps.Keys(runs)), found...)
	for n, state := range runs {
		updateRun(t, f.store, sc.ID, scan.Run{Scanner: n, State: state})
	}
	finish(t, f.store, sc.ID, scan.Completed, "")
	return get(t, f.store, sc.ID)
}

// running is a running scan of the site with a run of each scanner runs
// names, which have handed back found and still run.
func running(t *testing.T, f *fixture, st site.Site, runs []string, found ...finding.Finding) scan.Scan {
	t.Helper()
	sc, err := f.store.Enqueue(t.Context(), st.ID, job.Safe, scan.RouteDirect, false, st.URLs, st.Hosts, runs)
	if err != nil {
		t.Fatalf("Enqueue: %v", err)
	}
	markRunning(t, f.store, sc.ID)
	for _, n := range runs {
		updateRun(t, f.store, sc.ID, scan.Run{Scanner: n, State: scan.RunRunning})
	}
	if err := f.findings.Save(t.Context(), sc.ID, found); err != nil {
		t.Fatalf("Save: %v", err)
	}
	return sc
}

func (a api) findings(id int64) findingsJSON {
	a.t.Helper()
	rec := a.do(http.MethodGet, scanPath(id)+"/findings", "")
	for _, key := range []string{`"blocked_warning":`, `"coverage_warning":`} {
		if !strings.Contains(rec.Body.String(), key) {
			a.t.Fatalf("findings view %s has no %s", rec.Body.String(), key)
		}
	}
	return decode[findingsJSON](a.t, rec, http.StatusOK)
}

// byRule maps each finding to its rule id.
func byRule(t *testing.T, fs []markedJSON) map[string]markedJSON {
	t.Helper()
	out := make(map[string]markedJSON, len(fs))
	for _, m := range fs {
		if m.ID < 1 || len(m.Fingerprint) != 64 {
			t.Fatalf("finding %+v has no id or fingerprint", m)
		}
		out[m.RuleID] = m
	}
	return out
}

func TestFindingsViewMarksNewFixedUnknownDismissed(t *testing.T) {
	f := newFixture(t)
	a := f.api()
	shop := f.site("Shop", "https://shop.example/")
	at := "https://shop.example/"
	kept := fnd(zap.Name, "10038", "shop.example", at)
	gone := fnd(zap.Name, "10020", "shop.example", at)
	weak := fnd(testssl.Name, "BEAST", "shop.example", at)
	added := fnd(zap.Name, "10202", "shop.example", at)
	exposed := fnd(nuclei.Name, "git-config", "shop.example", at)
	cipher := fnd(testssl.Name, "LUCKY13", "shop.example", at)

	// The baseline: testssl failed, so neither its findings then nor now say
	// what changed.
	base := ran(t, f, shop, map[string]scan.RunState{
		zap.Name: scan.RunCompleted, nuclei.Name: scan.RunCompleted, testssl.Name: scan.RunFailed,
	}, kept, gone, weak)
	if got := a.findings(base.ID); got.HasBaseline || got.BaselineScanID != 0 || got.DismissedCount != 0 ||
		len(got.Findings) != 3 || got.Fixed == nil || len(got.Fixed) != 0 {
		t.Fatalf("the first scan's findings view = %+v, want no baseline and nothing marked", got)
	}
	if raw := a.do(http.MethodGet, scanPath(base.ID)+"/findings", "").Body.String(); strings.Contains(raw, "baseline_scan_id") {
		t.Fatalf("a view without a baseline names one: %s", raw)
	}

	current := ran(t, f, shop, map[string]scan.RunState{
		zap.Name: scan.RunCompleted, nuclei.Name: scan.RunCompleted, testssl.Name: scan.RunCompleted,
	}, kept, added, exposed, cipher)
	if err := f.findings.Dismiss(t.Context(), shop.ID, exposed.Fingerprint(), "served on purpose"); err != nil {
		t.Fatalf("Dismiss: %v", err)
	}
	// A dismissal of a finding the scan does not have is not counted.
	if err := f.findings.Dismiss(t.Context(), shop.ID, gone.Fingerprint(), ""); err != nil {
		t.Fatalf("Dismiss: %v", err)
	}

	got := a.findings(current.ID)
	if !got.HasBaseline || got.BaselineScanID != base.ID || got.DismissedCount != 1 {
		t.Fatalf("findings view = %+v, want baseline %d and 1 dismissed", got, base.ID)
	}
	marks := byRule(t, got.Findings)
	want := map[string]markedJSON{
		"10038":      {},
		"10202":      {New: true},
		"git-config": {New: true, Dismissed: true, DismissalReason: "served on purpose"},
		"LUCKY13":    {Unknown: true},
	}
	if len(marks) != len(want) {
		t.Fatalf("findings = %+v, want rules %v", got.Findings, want)
	}
	for rule, w := range want {
		m := marks[rule]
		if m.New != w.New || m.Unknown != w.Unknown || m.Dismissed != w.Dismissed || m.DismissalReason != w.DismissalReason {
			t.Errorf("rule %s = %+v, want new %v, unknown %v, dismissed %v with reason %q",
				rule, m, w.New, w.Unknown, w.Dismissed, w.DismissalReason)
		}
	}
	// Fixed: zap's 10020 is gone and zap completed both times. testssl's
	// BEAST is gone too, but testssl failed in the baseline.
	if len(got.Fixed) != 1 || got.Fixed[0].RuleID != "10020" || got.Fixed[0].ID < 1 ||
		got.Fixed[0].Fingerprint != gone.Fingerprint() {
		t.Fatalf("fixed = %+v, want zap's 10020 alone, with its id and fingerprint", got.Fixed)
	}

	// A scan still running compares with the latest completed one, but none
	// of its scanners has completed, so it can tell neither new nor fixed.
	live := running(t, f, shop, names, kept, added)
	got = a.findings(live.ID)
	if !got.HasBaseline || got.BaselineScanID != current.ID || len(got.Fixed) != 0 {
		t.Fatalf("a running scan's findings view = %+v, want baseline %d and nothing fixed", got, current.ID)
	}
	for _, m := range got.Findings {
		if !m.Unknown || m.New {
			t.Errorf("a running scan's finding %+v is not unknown", m)
		}
	}
}

// A blocked scan's findings view says it was blocked, so a client that reads
// the view alone never takes what the scan did not find again for fixes. A
// scan that was not blocked says it was not.
func TestFindingsViewCarriesTheBlockedWarning(t *testing.T) {
	f := newFixture(t)
	a := f.api()
	shop := f.site("Shop", "https://shop.example/")
	at := "https://shop.example/"
	kept := fnd(zap.Name, "10038", "shop.example", at)
	gone := fnd(zap.Name, "10020", "shop.example", at)
	base := ran(t, f, shop, map[string]scan.RunState{zap.Name: scan.RunCompleted}, kept, gone)
	blocked := running(t, f, shop, []string{zap.Name}, kept)
	const reason = "zap met a challenge or a wall status in 70% of its 1000 answers."
	if err := f.store.SetBlocked(t.Context(), blocked.ID, reason); err != nil {
		t.Fatalf("SetBlocked: %v", err)
	}
	updateRun(t, f.store, blocked.ID, scan.Run{Scanner: zap.Name, State: scan.RunCompleted})
	finish(t, f.store, blocked.ID, scan.Completed, "")

	got := a.findings(blocked.ID)
	if !got.BlockedWarning || len(got.Fixed) != 1 || got.Fixed[0].RuleID != "10020" {
		t.Fatalf("the blocked scan's findings view = %+v, want the warning beside zap's 10020 as fixed", got)
	}
	if got := a.findings(base.ID); got.BlockedWarning {
		t.Errorf("the findings view of a scan that was not blocked = %+v, want no warning", got)
	}
}

// A blocked scan is never the baseline: a scan compared with one would read
// what the block hid as new. The findings view, which the export and MCP's
// findings_view read too, compares with the latest clean scan, and a scan
// whose earlier scans were all blocked reads as a first scan.
func TestFindingsViewNeverComparesWithABlockedScan(t *testing.T) {
	f := newFixture(t)
	a := f.api()
	shop := f.site("Shop", "https://shop.example/")
	at := "https://shop.example/"
	kept := fnd(zap.Name, "10038", "shop.example", at)
	hidden := fnd(zap.Name, "10020", "shop.example", at)
	blockedRun := func(found ...finding.Finding) scan.Scan {
		t.Helper()
		sc := running(t, f, shop, []string{zap.Name}, found...)
		if err := f.store.SetBlocked(t.Context(), sc.ID, "zap met a challenge or a wall status in 70% of its 1000 answers."); err != nil {
			t.Fatalf("SetBlocked: %v", err)
		}
		updateRun(t, f.store, sc.ID, scan.Run{Scanner: zap.Name, State: scan.RunCompleted})
		finish(t, f.store, sc.ID, scan.Completed, "")
		return sc
	}

	// Every earlier scan blocked: no baseline, so nothing is new or fixed.
	first := blockedRun(kept)
	afterBlocked := ran(t, f, shop, map[string]scan.RunState{zap.Name: scan.RunCompleted}, kept, hidden)
	got := a.findings(afterBlocked.ID)
	if got.HasBaseline || got.BaselineScanID != 0 || len(got.Fixed) != 0 {
		t.Fatalf("the findings view after blocked scan %d alone = %+v, want no baseline", first.ID, got)
	}
	for _, m := range got.Findings {
		if m.New || m.Unknown {
			t.Errorf("finding %+v is marked, want no mark without a baseline", m)
		}
	}

	// A blocked scan between two clean ones is skipped: the block hid
	// 10020, which is not new since the clean scan before had it.
	blockedRun(kept)
	current := ran(t, f, shop, map[string]scan.RunState{zap.Name: scan.RunCompleted}, kept, hidden)
	got = a.findings(current.ID)
	if !got.HasBaseline || got.BaselineScanID != afterBlocked.ID || len(got.Fixed) != 0 {
		t.Fatalf("the findings view = %+v, want baseline %d, the clean scan, and nothing fixed", got, afterBlocked.ID)
	}
	if m := byRule(t, got.Findings)["10020"]; m.New || m.Unknown {
		t.Errorf("10020 = %+v, want it neither new nor unknown", m)
	}
}

// R21: a scan whose coverage egress cut, a start URL's host and port it could
// not reach or a refusal on the site's own hosts, may no longer find what it
// could not reach, as when an http:// site went down and egress answered
// feroxbuster's every request with its own 502. Its findings view carries the
// scan view's coverage_warning beside blocked_warning, so a client that reads
// it alone never takes those for fixes. A finished scan's refusals are the
// stored ones, a running scan's those egress has logged so far, and a
// third-party host egress refused cuts nothing.
func TestFindingsViewCarriesTheCoverageWarning(t *testing.T) {
	f := newFixture(t)
	a := f.api()
	shop := f.site("Shop", "http://shop.example/")
	at := "http://shop.example/"
	kept := fnd(zap.Name, "10038", "shop.example", at)
	gone := fnd(zap.Name, "10020", "shop.example", at)
	ran(t, f, shop, map[string]scan.RunState{zap.Name: scan.RunCompleted}, kept, gone)

	down := ran(t, f, shop, map[string]scan.RunState{zap.Name: scan.RunCompleted}, kept)
	if err := f.store.SaveRefusals(t.Context(), down.ID, []scan.Refused{
		{Host: "shop.example", Port: 80, Reason: egress.ReasonUnreachable},
	}); err != nil {
		t.Fatalf("SaveRefusals: %v", err)
	}
	got := a.findings(down.ID)
	if !got.CoverageWarning || got.BlockedWarning || len(got.Fixed) != 1 || got.Fixed[0].RuleID != "10020" {
		t.Fatalf("the findings view of a scan that could not reach its start URL = %+v, "+
			"want the coverage warning beside zap's 10020 as fixed", got)
	}
	if v := a.view(down.ID); !v.CoverageWarning {
		t.Fatalf("the scan view = %+v, want the coverage warning the findings view carries", v)
	}

	fonts := ran(t, f, shop, map[string]scan.RunState{zap.Name: scan.RunCompleted}, kept)
	if err := f.store.SaveRefusals(t.Context(), fonts.ID, []scan.Refused{
		{Host: "fonts.example.net", Port: 443, Reason: egress.ReasonOutOfScope},
	}); err != nil {
		t.Fatalf("SaveRefusals: %v", err)
	}
	if got := a.findings(fonts.ID); got.CoverageWarning {
		t.Errorf("the findings view of a scan that refused only another site = %+v, want no coverage warning", got)
	}

	live := running(t, f, shop, []string{zap.Name}, kept)
	if got := a.findings(live.ID); got.CoverageWarning {
		t.Fatalf("the findings view of a running scan egress refused nothing for = %+v, want no coverage warning", got)
	}
	f.scope.refuse(egress.Refusal{ScanID: live.ID, Host: "shop.example", Port: 80, Reason: egress.ReasonUnreachable})
	if got := a.findings(live.ID); !got.CoverageWarning {
		t.Errorf("the findings view of a running scan whose start URL egress could not reach = %+v, "+
			"want the coverage warning", got)
	}
}

// The first scan after an upgrade that bundles a scanner compares with a
// scan that had no run of it. That scanner did not complete in the baseline,
// so none of its findings is new and none is fixed.
func TestFindingsViewTreatsAScannerTheBaselineLacksAsUnknown(t *testing.T) {
	f := newFixture(t)
	a := f.api()
	shop := f.site("Shop", "https://shop.example/")
	at := "https://shop.example/"
	kept := fnd(zap.Name, "10038", "shop.example", at)
	gone := fnd(zap.Name, "10020", "shop.example", at)
	served := fnd(feroxbuster.Name, "sensitive-file", "shop.example", "https://shop.example/web.config")

	before := map[string]scan.RunState{
		zap.Name: scan.RunCompleted, nuclei.Name: scan.RunCompleted, testssl.Name: scan.RunCompleted,
	}
	base := ran(t, f, shop, before, kept, gone)
	after := maps.Clone(before)
	after[feroxbuster.Name] = scan.RunCompleted
	current := ran(t, f, shop, after, kept, served)

	got := a.findings(current.ID)
	if !got.HasBaseline || got.BaselineScanID != base.ID {
		t.Fatalf("findings view = %+v, want baseline %d", got, base.ID)
	}
	marks := byRule(t, got.Findings)
	if len(marks) != 2 {
		t.Fatalf("findings = %+v, want zap's 10038 and feroxbuster's sensitive-file", got.Findings)
	}
	if m := marks["sensitive-file"]; m.Scanner != feroxbuster.Name || !m.Unknown || m.New {
		t.Errorf("feroxbuster's finding = %+v, want unknown and not new", m)
	}
	// zap completed in both scans, so its finding is compared as before.
	if m := marks["10038"]; m.Unknown || m.New {
		t.Errorf("zap's kept finding = %+v, want neither unknown nor new", m)
	}
	if len(got.Fixed) != 1 || got.Fixed[0].Scanner != zap.Name || got.Fixed[0].RuleID != "10020" {
		t.Fatalf("fixed = %+v, want zap's 10020 alone and nothing of feroxbuster's", got.Fixed)
	}
}

// changedCertificate is what the scan page and the export say of a scan whose
// certificate differs from the site's earlier scans'.
const changedCertificate = "The certificate this scan saw differs from the one the site's earlier scans saw. A renewal " +
	"does this, and so can a Tor exit that intercepts the connection, so check when the site's certificate was issued."

// The view flags a scan whose certificate differs from the site's earlier
// scans', as soon as its run is stored and once it ended, and so does the
// export. The site's first scan and a scan that saw no certificate have
// nothing to compare, and read as unchanged.
func TestScanViewFlagsAChangedCertificate(t *testing.T) {
	f := newFixture(t)
	a := f.api()
	shop := f.site("Shop", "https://shop.example/")
	saved := func(sc scan.Scan, c byte) {
		t.Helper()
		if err := f.store.SaveCertificates(t.Context(), sc.ID, []job.Certificate{certAt("shop.example", 443, c)}); err != nil {
			t.Fatalf("SaveCertificates: %v", err)
		}
	}
	export := func(id int64) string {
		t.Helper()
		return wantReport(t, a.do(http.MethodGet, scanPath(id)+"/export", ""))
	}

	first := running(t, f, shop, names)
	saved(first, 'a')
	finish(t, f.store, first.ID, scan.Completed, "")
	none := ran(t, f, shop, map[string]scan.RunState{testssl.Name: scan.RunFailed})
	for _, sc := range []scan.Scan{first, none} {
		if v := a.view(sc.ID); v.CertificateChanged {
			t.Fatalf("scan %d with nothing to compare reads as changed: %+v", sc.ID, v)
		}
		if strings.Contains(export(sc.ID), "certificate this scan saw") {
			t.Fatalf("the export of scan %d says its certificate changed", sc.ID)
		}
	}

	renewed := running(t, f, shop, names)
	saved(renewed, 'b')
	if v := a.view(renewed.ID); v.Status != "running" || !v.CertificateChanged {
		t.Fatalf("a running scan whose testssl run saw another certificate = %+v, want it flagged", v)
	}
	finish(t, f.store, renewed.ID, scan.Completed, "")
	if v := a.view(renewed.ID); !v.CertificateChanged {
		t.Fatalf("the completed scan with another certificate = %+v, want it flagged", v)
	}
	if body := export(renewed.ID); !strings.Contains(body, changedCertificate) {
		t.Fatalf("the export does not say the certificate changed:\n%s", body)
	}
}
