package scan_test

import (
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"outrider/internal/egress"
	"outrider/internal/scan"
	"outrider/internal/scanner/job"
	"outrider/internal/scanner/nuclei"
	"outrider/internal/scanner/testssl"
	"outrider/internal/scanner/zap"
)

// The owner's words for a Tor scan blocked at its start, a start probe that
// failed and an end probe that failed, word for word.
const (
	msgBlockedAtStart = "Blocked through Tor: the site challenged or refused Tor"
	msgProbeFailed    = "Outrider could not probe the site through Tor"
	msgEndProbeFailed = "Outrider could not probe the site through Tor as the scan ended, so a block may have gone unseen."
	msgNoneCompleted  = "no scanner completed its run"
)

// Two start URLs of one site.
const (
	shopURL    = "https://shop.example/"
	accountURL = "https://shop.example/account"
)

// challenged is a probe's verdict on url behind Cloudflare's challenge.
func challenged(url string) egress.ProbeResult {
	return egress.ProbeResult{URL: url, Blocked: true, Status: http.StatusForbidden, Reason: "cloudflare challenge"}
}

// noAnswerThroughTor is a probe's verdict on url when Tor gave no answer
// after the retry.
func noAnswerThroughTor(url string) egress.ProbeResult {
	return egress.ProbeResult{URL: url, Blocked: true, Reason: "no answer through Tor"}
}

// wantBlocked checks that the scan reads as blocked, for reason.
func wantBlocked(t *testing.T, sc scan.Scan, reason string) {
	t.Helper()
	if !sc.BlockedWarning || sc.BlockedReason != reason {
		t.Fatalf("scan %d is blocked %v with %q, want the warning with %q", sc.ID, sc.BlockedWarning, sc.BlockedReason,
			reason)
	}
}

// wantNotBlocked checks that the scan carries no blocked warning.
func wantNotBlocked(t *testing.T, sc scan.Scan) {
	t.Helper()
	if sc.BlockedWarning || sc.BlockedReason != "" {
		t.Fatalf("scan %d is blocked %v with %q, want no warning", sc.ID, sc.BlockedWarning, sc.BlockedReason)
	}
}

// rounds are the rounds p probed for the scan with id, in order.
func rounds(p *fakeProber, id int64) []egress.ProbeRound {
	var out []egress.ProbeRound
	for _, c := range p.probed() {
		if c.ScanID == id {
			out = append(out, c.Round)
		}
	}
	return out
}

// wantNoJob checks that no scanner got a job of the scan with id.
func wantNoJob(t *testing.T, f *fixture, id int64) {
	t.Helper()
	for _, n := range names {
		jobs := f.dir(n).submitted()
		for i := range jobs {
			if jobs[i].ScanID == id {
				t.Fatalf("%s got a job of scan %d, want none", n, id)
			}
		}
	}
}

// Every start URL blocked through Tor ends the scan before any job, with the
// reason as its error and its blocked reason. Its end still clears the Tor
// scope and asks Tor for new circuits, and no end probe follows the failure.
func TestTorScanBlockedAtStartEndsBeforeAnyJob(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		f.runWorker()
		st := f.site("Shop", shopURL, accountURL)
		f.torProber.answer(egress.ProbeStart, challenged(shopURL), noAnswerThroughTor(accountURL))
		sc := f.startOn(scan.RouteTor, st.ID, job.Safe, false, nil)

		got := f.get(sc.ID)
		if got.Status != scan.Failed || got.Error != msgBlockedAtStart {
			t.Fatalf("scan = %v %q, want failed with %q", got.Status, got.Error, msgBlockedAtStart)
		}
		wantBlocked(t, got, msgBlockedAtStart)
		wantNoJob(t, f, sc.ID)
		if f.torScope.live() {
			t.Error("the Tor scope is still published after the scan ended")
		}
		if newnym := f.rec.matching("tor newnym"); len(newnym) != 1 {
			t.Errorf("Tor got %v, want one NEWNYM at the scan's end", newnym)
		}
		n := strconv.FormatInt(sc.ID, 10)
		want := []string{"clear direct scope", "publish tor " + n, "probe tor start " + n, "clear direct scope", "clear tor scope"}
		if steps := f.rec.matching("publish", "probe", "clear direct scope", "clear tor scope"); !reflect.DeepEqual(steps, want) {
			t.Fatalf("steps = %v, want the probe once the scope is published, and only the start's", steps)
		}
	})
}

// Some start URLs blocked through Tor: the scan runs, and its page says so at
// once, naming those URLs alone, and keeps saying so once it completed.
func TestTorScanPartlyBlockedCompletesWithWarning(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		f.runWorker()
		a := f.api()
		st := f.site("Shop", shopURL, accountURL)
		f.torProber.answer(egress.ProbeStart, challenged(accountURL))
		sc := f.startOn(scan.RouteTor, st.ID, job.Safe, false, nil)
		const reason = "Blocked through Tor at the start: " + accountURL + "."

		if v := a.view(sc.ID); v.Status != "running" || !v.BlockedWarning || v.BlockedReason != reason {
			t.Fatalf("while running, the view = %+v, want the warning with %q", v, reason)
		}
		for _, n := range names {
			if jobs := f.dir(n).submitted(); len(jobs) != 1 {
				t.Fatalf("%s got %d jobs, want 1", n, len(jobs))
			}
		}
		f.endAll(job.Completed, "")
		f.advance(poll)
		got := f.get(sc.ID)
		wantStatus(t, got, scan.Completed)
		wantBlocked(t, got, reason)
	})
}

// A start URL the site blocks once the scan has run is caught by the probe at
// its end, which runs while the scope still names the scan: before its
// refusals are saved and its scope is cleared.
func TestTorScanBlockedAtEndWarns(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		f.runWorker()
		sc := f.startOn(scan.RouteTor, f.site("Shop", shopURL, accountURL).ID, job.Safe, false, nil)
		wantNotBlocked(t, f.get(sc.ID))
		f.torProber.answer(egress.ProbeEnd, egress.ProbeResult{
			URL: accountURL, Blocked: true, Status: http.StatusTooManyRequests, Reason: "429 with a captcha",
		})
		f.endAll(job.Completed, "")
		f.advance(poll)

		got := f.get(sc.ID)
		wantStatus(t, got, scan.Completed)
		wantBlocked(t, got, "Blocked through Tor at the end: "+accountURL+".")
		n := strconv.FormatInt(sc.ID, 10)
		want := []string{"probe tor start " + n, "probe tor end " + n, "refusals tor " + n, "clear tor scope"}
		if steps := f.rec.matching("probe tor", "refusals tor", "clear tor scope"); !reflect.DeepEqual(steps, want) {
			t.Fatalf("steps = %v, want %v", steps, want)
		}
	})
}

// Review Focus 2: Tor stops in the middle of a scan. Every request then fails
// at egress, a tunnel with a 502 and a plain HTTP request with its connection
// closed, neither of them a wall, so the runs' wall counts read clean, and the
// end probe reaches no start URL. The scan completes with
// a blocked warning, never clean.
func TestTorScanWhoseEndProbeCannotReachWarns(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		f.runWorker()
		sc := f.startOn(scan.RouteTor, f.site("Shop", shopURL, accountURL).ID, job.Safe, false, nil)
		f.torProber.answer(egress.ProbeEnd, noAnswerThroughTor(shopURL), noAnswerThroughTor(accountURL))
		f.dir(zap.Name).endObserved(t, job.Completed, job.Answers{Total: 1000})
		f.dir(nuclei.Name).end(t, job.Completed, "")
		f.dir(testssl.Name).end(t, job.Completed, "")
		f.advance(poll)

		got := f.get(sc.ID)
		wantStatus(t, got, scan.Completed)
		wantBlocked(t, got, "Blocked through Tor at the end: "+shopURL+", "+accountURL+".")
	})
}

// Review Focus 3: the Tor egress never answers the start probe. The scan
// fails with the reason once the probe wait is over, before any job, and the
// Tor scope is cleared. A probe that fails at once ends it the same way.
func TestTorScanFailsWhenTheStartProbeTimesOut(t *testing.T) {
	cases := []struct {
		name  string
		setup func(*fakeProber)
		wait  time.Duration
	}{
		{"it never answers", func(p *fakeProber) { p.hold(egress.ProbeStart) }, probeWait},
		{"it cannot be asked", func(p *fakeProber) {
			p.fail(egress.ProbeStart, errors.New("write probe request /scope-tor/probe.json: read-only file system"))
		}, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newFixture(t)
				f.runWorker()
				c.setup(f.torProber)
				sc := f.startOn(scan.RouteTor, f.site("Shop", shopURL).ID, job.Safe, false, nil)
				if c.wait > 0 {
					f.advance(c.wait - time.Second)
					wantStatus(t, f.get(sc.ID), scan.Running)
					wantNoJob(t, f, sc.ID)
					f.advance(time.Second)
				}

				got := f.get(sc.ID)
				if got.Status != scan.Failed || got.Error != msgProbeFailed {
					t.Fatalf("scan = %v %q, want failed with %q", got.Status, got.Error, msgProbeFailed)
				}
				wantNoJob(t, f, sc.ID)
				if f.torScope.live() {
					t.Error("the Tor scope is still published after the scan failed")
				}
				if r := rounds(f.torProber, sc.ID); !reflect.DeepEqual(r, []egress.ProbeRound{egress.ProbeStart}) {
					t.Errorf("the scan was probed %v, want the start alone", r)
				}
			})
		})
	}
}

// An end probe that fails, or that egress never answers within the probe
// wait, is no evidence that nothing was blocked, so the scan completes with a
// blocked warning saying a block may have gone unseen. The scope stays
// published while the worker waits, since egress probes only a scan its scope
// names.
func TestEndProbeFailureWarns(t *testing.T) {
	cases := []struct {
		name  string
		setup func(*fakeProber)
		wait  time.Duration
	}{
		{"egress cannot be asked", func(p *fakeProber) {
			p.fail(egress.ProbeEnd, errors.New("read probe results /egress-tor-log/1-end.probe.json: permission denied"))
		}, 0},
		{"egress never answers", func(p *fakeProber) { p.hold(egress.ProbeEnd) }, probeWait},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newFixture(t)
				f.runWorker()
				sc := f.startOn(scan.RouteTor, f.site("Shop", shopURL).ID, job.Safe, false, nil)
				c.setup(f.torProber)
				f.endAll(job.Completed, "")
				f.advance(poll)
				if c.wait > 0 {
					wantStatus(t, f.get(sc.ID), scan.Running)
					if !f.torScope.live() {
						t.Fatal("the Tor scope was cleared while the end probe waits")
					}
					f.advance(c.wait)
				}

				got := f.get(sc.ID)
				wantStatus(t, got, scan.Completed)
				wantBlocked(t, got, msgEndProbeFailed)
			})
		})
	}
}

// R3: the end probe runs on every end of a Tor scan but a cancel, a worker
// stop, a deleted scan or a scan-level failure (the start's own failures,
// TestTorScanBlockedAtStartEndsBeforeAnyJob).
func TestCancelledTorScanSkipsTheEndProbe(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		stop := f.runWorker()
		st := f.site("Shop", shopURL)
		start := []egress.ProbeRound{egress.ProbeStart}

		cancelled := f.startOn(scan.RouteTor, st.ID, job.Safe, false, nil)
		f.cancel(cancelled.ID)
		f.endAll(job.Cancelled, "")
		f.advance(poll)
		wantStatus(t, f.get(cancelled.ID), scan.Cancelled)
		if r := rounds(f.torProber, cancelled.ID); !reflect.DeepEqual(r, start) {
			t.Errorf("the cancelled scan was probed %v, want the start alone", r)
		}

		vanished := f.startOn(scan.RouteTor, st.ID, job.Safe, false, nil)
		exec(t, f.db, `DELETE FROM scans WHERE id = ?`, vanished.ID)
		f.endAll(job.Completed, "")
		f.advance(poll)
		if r := rounds(f.torProber, vanished.ID); !reflect.DeepEqual(r, start) {
			t.Errorf("the deleted scan was probed %v, want the start alone", r)
		}

		abandoned := f.startOn(scan.RouteTor, st.ID, job.Safe, false, nil)
		stop()
		wantStatus(t, f.get(abandoned.ID), scan.Running)
		if r := rounds(f.torProber, abandoned.ID); !reflect.DeepEqual(r, start) {
			t.Errorf("the scan the worker's stop abandoned was probed %v, want the start alone", r)
		}
	})
}

// R3: a run that failed does not skip the end probe, nor do runs that all
// failed, which fail the scan with no scan-level failure. A failed scan keeps
// its error and carries the end probe's warning too.
func TestEndProbeRunsAfterFailedRuns(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		f.runWorker()
		st := f.site("Shop", shopURL)
		both := []egress.ProbeRound{egress.ProbeStart, egress.ProbeEnd}

		one := f.startOn(scan.RouteTor, st.ID, job.Safe, false, nil)
		f.dir(zap.Name).end(t, job.Failed, "zap exited with status 1")
		f.dir(nuclei.Name).end(t, job.Completed, "")
		f.dir(testssl.Name).end(t, job.TimedOut, "")
		f.advance(poll)
		wantStatus(t, f.get(one.ID), scan.Completed)
		if r := rounds(f.torProber, one.ID); !reflect.DeepEqual(r, both) {
			t.Errorf("the scan with a failed run was probed %v, want at its start and its end", r)
		}

		f.torProber.answer(egress.ProbeEnd, challenged(shopURL))
		all := f.startOn(scan.RouteTor, st.ID, job.Safe, false, nil)
		f.endAll(job.Failed, "the tool exited with status 1")
		f.advance(poll)
		got := f.get(all.ID)
		if got.Status != scan.Failed || got.Error != msgNoneCompleted {
			t.Fatalf("scan = %v %q, want failed with %q", got.Status, got.Error, msgNoneCompleted)
		}
		wantBlocked(t, got, "Blocked through Tor at the end: "+shopURL+".")
		if r := rounds(f.torProber, all.ID); !reflect.DeepEqual(r, both) {
			t.Errorf("the scan whose runs all failed was probed %v, want at its start and its end", r)
		}
	})
}

// A WAF that trips blocks every request after it, which shows in the share of
// a scanner's answers that were walls, on either route. A share of at least
// half of at least 50 answers warns. Fewer answers, a lower share, no answers
// at all, or counts that cannot be right, give no warning of their own.
func TestBlockShareWarnsOnBothRoutes(t *testing.T) {
	cases := []struct {
		name    string
		answers map[string]job.Answers
		reason  string
	}{
		{"1000 answers, 700 blocked", map[string]job.Answers{zap.Name: {Total: 1000, Blocked: 700}},
			"zap met a challenge or a wall status in 70% of its 1000 answers."},
		{"50 answers, half blocked", map[string]job.Answers{zap.Name: {Total: 50, Blocked: 25}},
			"zap met a challenge or a wall status in 50% of its 50 answers."},
		{"two scanners blocked, in the runs' order", map[string]job.Answers{
			zap.Name: {Total: 1000, Blocked: 999}, nuclei.Name: {Total: 200, Blocked: 150},
		}, "nuclei met a challenge or a wall status in 75% of its 200 answers. " +
			"zap met a challenge or a wall status in 99% of its 1000 answers."},
		{"49 answers, all blocked", map[string]job.Answers{zap.Name: {Total: 49, Blocked: 49}}, ""},
		{"1000 answers, 400 blocked", map[string]job.Answers{zap.Name: {Total: 1000, Blocked: 400}}, ""},
		{"no answers", map[string]job.Answers{zap.Name: {}}, ""},
		{"more blocked than answers", map[string]job.Answers{zap.Name: {Total: 60, Blocked: 61}}, ""},
		{"negative counts", map[string]job.Answers{zap.Name: {Total: -100, Blocked: -60}}, ""},
	}
	for _, route := range []scan.Route{scan.RouteDirect, scan.RouteTor} {
		for _, c := range cases {
			t.Run(route.String()+" "+c.name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					f := newFixture(t)
					f.runWorker()
					sc := f.startOn(route, f.site("Shop", shopURL).ID, job.Safe, false, nil)
					for _, n := range names {
						if a, ok := c.answers[n]; ok {
							f.dir(n).endObserved(t, job.Completed, a)
							continue
						}
						f.dir(n).end(t, job.Completed, "")
					}
					f.advance(poll)

					got := f.get(sc.ID)
					wantStatus(t, got, scan.Completed)
					if c.reason == "" {
						wantNotBlocked(t, got)
						return
					}
					wantBlocked(t, got, c.reason)
				})
			})
		}
	}
}

// A site that stops answering, or an egress that dies, leaves a run that
// completed with most of its requests unanswered, which its answers alone
// never show: feroxbuster then counts the start URL's one answer, or none. A
// run that got no answer to half or more of at least 50 requests warns, on
// either route, beside the walls' share and with it. Fewer requests, a lower
// share, or a status that does not count its requests, as ZAP's and an older
// runner's do not, give no warning of their own. The share is of every
// request, never of the few answers feroxbuster keeps, so a run that kept 9
// answers of 4,760 and lost 47 requests reads clean. Counts that cannot be
// right are no evidence, and are judged apart: bad request counts leave the
// wall counts' evidence standing, and bad wall counts the request counts'.
func TestUnansweredShareWarnsOnBothRoutes(t *testing.T) {
	cases := []struct {
		name    string
		answers job.Answers
		reason  string
	}{
		{"the route died after the start URL's answer", job.Answers{Total: 1, Requests: 1200, Unanswered: 1164},
			"zap got no answer to 97% of its 1200 requests."},
		{"counted from the statistics alone", job.Answers{Total: 36, Requests: 1200, Unanswered: 1164},
			"zap got no answer to 97% of its 1200 requests."},
		{"half of 1200", job.Answers{Total: 9, Requests: 1200, Unanswered: 600},
			"zap got no answer to 50% of its 1200 requests."},
		{"half of 50", job.Answers{Requests: 50, Unanswered: 25}, "zap got no answer to 50% of its 50 requests."},
		{"walls and no answers both", job.Answers{Total: 100, Blocked: 60, Requests: 1200, Unanswered: 1000},
			"zap met a challenge or a wall status in 60% of its 100 answers. zap got no answer to 83% of its 1200 requests."},
		{"just under half", job.Answers{Total: 9, Requests: 1200, Unanswered: 599}, ""},
		{"49 requests, 40 unanswered", job.Answers{Total: 9, Requests: 49, Unanswered: 40}, ""},
		{"9 kept of 4760, 47 unanswered", job.Answers{Total: 9, Requests: 4760, Unanswered: 47}, ""},
		{"no request counts", job.Answers{Total: 9}, ""},
		{"more unanswered than requests", job.Answers{Total: 1000, Blocked: 700, Requests: 10, Unanswered: 20},
			"zap met a challenge or a wall status in 70% of its 1000 answers."},
		{"negative unanswered", job.Answers{Total: 1000, Blocked: 700, Requests: 1200, Unanswered: -1},
			"zap met a challenge or a wall status in 70% of its 1000 answers."},
		{"more walls than answers", job.Answers{Total: 60, Blocked: 61, Requests: 1200, Unanswered: 1164},
			"zap got no answer to 97% of its 1200 requests."},
		{"too many requests to take a share of", job.Answers{Requests: math.MaxInt, Unanswered: math.MaxInt}, ""},
	}
	for _, route := range []scan.Route{scan.RouteDirect, scan.RouteTor} {
		for _, c := range cases {
			t.Run(route.String()+" "+c.name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					f := newFixture(t)
					f.runWorker()
					sc := f.startOn(route, f.site("Shop", shopURL).ID, job.Safe, false, nil)
					f.dir(zap.Name).endObserved(t, job.Completed, c.answers)
					f.dir(nuclei.Name).end(t, job.Completed, "")
					f.dir(testssl.Name).end(t, job.Completed, "")
					f.advance(poll)

					got := f.get(sc.ID)
					wantStatus(t, got, scan.Completed)
					if c.reason == "" {
						wantNotBlocked(t, got)
						return
					}
					wantBlocked(t, got, c.reason)
				})
			})
		}
	}
}

// A run that got no answer at all ends failed in the runner (feroxbuster's
// Findings, TestFindingsFailARunThatGotNoAnswer), and a run that failed is
// left out of the comparison: what its scanner found in the baseline is
// neither fixed nor listed, never read as gone. Its one unanswered request is
// under the share rule's floor, so the run's failure, not a blocked warning,
// says it reached nothing.
func TestARunThatGotNoAnswerNeverMakesFindingsFixed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		f.runWorker()
		a := f.api()
		st := f.site("Shop", shopURL)
		backup := fnd(zap.Name, "sensitive-file", "shop.example", shopURL+"backup.zip")
		base := f.start(st.ID, job.Safe, false, nil)
		f.dir(zap.Name).end(t, job.Completed, "", backup)
		f.dir(nuclei.Name).end(t, job.Completed, "")
		f.dir(testssl.Name).end(t, job.Completed, "")
		f.advance(poll)
		wantStatus(t, f.get(base.ID), scan.Completed)

		const msg = "read the tool's findings: feroxbuster got no answer from the site"
		dead := f.start(st.ID, job.Safe, false, nil)
		z := f.dir(zap.Name)
		z.mu.Lock()
		z.found, z.hasFound = nil, true
		z.mu.Unlock()
		z.write(t, job.Status{
			State: job.Failed, Error: msg,
			Observed: &job.Observations{Answers: &job.Answers{Requests: 1, Unanswered: 1}},
		})
		f.dir(nuclei.Name).end(t, job.Completed, "")
		f.dir(testssl.Name).end(t, job.Completed, "")
		f.advance(poll)

		got := f.get(dead.ID)
		wantStatus(t, got, scan.Completed)
		if r := wantRun(t, got, zap.Name, scan.RunFailed); r.Error != msg {
			t.Errorf("zap run error = %q, want %q", r.Error, msg)
		}
		wantNotBlocked(t, got)
		v := a.findings(dead.ID)
		if !v.HasBaseline || v.BaselineScanID != base.ID || len(v.Fixed) != 0 || len(v.Findings) != 0 {
			t.Fatalf("findings view = %+v, want baseline %d with nothing fixed", v, base.ID)
		}
	})
}

// A total challenge can leave a scanner few answers, ZAP about 5, every one a
// wall. A share of 100% warns whatever the total when a probe found a start
// URL answering 403, 429 or 503, which the probes judge no block on its own,
// on either route. Without that answer, or with fewer than all blocked, or
// with no answers, a small total stays no evidence.
func TestFullBlockShareOfFewAnswersWarnsBehindAWalledStartURL(t *testing.T) {
	bare := func(status int) egress.ProbeResult { return egress.ProbeResult{URL: shopURL, Status: status} }
	cases := []struct {
		name       string
		route      scan.Route
		start, end egress.ProbeResult
		answers    job.Answers
		reason     string
	}{
		{"direct, a bare 403 at the start", scan.RouteDirect, bare(http.StatusForbidden), bare(0), job.Answers{Total: 5, Blocked: 5},
			"zap met a challenge or a wall status in 100% of its 5 answers."},
		{"Tor, a bare 429 at the start", scan.RouteTor, bare(http.StatusTooManyRequests), bare(http.StatusOK),
			job.Answers{Total: 5, Blocked: 5}, "zap met a challenge or a wall status in 100% of its 5 answers."},
		{"Tor, a bare 503 at the end", scan.RouteTor, bare(http.StatusOK), bare(http.StatusServiceUnavailable),
			job.Answers{Total: 3, Blocked: 3}, "zap met a challenge or a wall status in 100% of its 3 answers."},
		{"a 403 at the start and one answer not blocked", scan.RouteTor, bare(http.StatusForbidden), bare(http.StatusOK),
			job.Answers{Total: 5, Blocked: 4}, ""},
		{"a 403 at the start and no answers", scan.RouteTor, bare(http.StatusForbidden), bare(http.StatusOK),
			job.Answers{}, ""},
		{"no wall at either probe", scan.RouteTor, bare(http.StatusOK), bare(http.StatusOK), job.Answers{Total: 5, Blocked: 5}, ""},
		{"a 404 at the start", scan.RouteDirect, bare(http.StatusNotFound), bare(0), job.Answers{Total: 5, Blocked: 5}, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newFixture(t)
				f.runWorker()
				p := f.prober
				if c.route == scan.RouteTor {
					p = f.torProber
				}
				p.answer(egress.ProbeStart, c.start)
				p.answer(egress.ProbeEnd, c.end)
				sc := f.startOn(c.route, f.site("Shop", shopURL).ID, job.Safe, false, nil)
				f.dir(zap.Name).endObserved(t, job.Completed, c.answers)
				f.dir(nuclei.Name).end(t, job.Completed, "")
				f.dir(testssl.Name).end(t, job.Completed, "")
				f.advance(poll)

				got := f.get(sc.ID)
				wantStatus(t, got, scan.Completed)
				if c.reason == "" {
					wantNotBlocked(t, got)
					return
				}
				wantBlocked(t, got, c.reason)
			})
		})
	}
}

// Plan A R28: a direct scan probes its start URLs too, through the direct
// egress, at its start alone, to find a redirect out of its scope and whether
// any start URL answers at all. The probe carries no session, and its
// verdicts set no warning. A probe that fails or never answers leaves the
// scan to run once the probe wait is over.
func TestDirectScanProbesOnlyForRedirects(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		f.runWorker()
		st := f.site("Shop", shopURL)
		const secret = "sid=s3ss10n-Value-4c1d"
		f.prober.answer(egress.ProbeStart, challenged(shopURL))
		sc := f.start(st.ID, job.Safe, false, job.Headers{{Name: "Cookie", Value: secret}})

		if jobs := f.dir(zap.Name).submitted(); len(jobs) != 1 || len(jobs[0].Headers) != 1 {
			t.Fatalf("zap's jobs = %+v, want one with the session", jobs)
		}
		calls := f.prober.probed()
		want := []probeCall{{ScanID: sc.ID, Round: egress.ProbeStart, URLs: []string{shopURL}}}
		if !reflect.DeepEqual(calls, want) {
			t.Fatalf("the direct egress was asked %+v, want %+v", calls, want)
		}
		if b, err := json.Marshal(calls); err != nil || strings.Contains(string(b), secret) {
			t.Fatalf("the probe was asked %s (%v), want it without the session", b, err)
		}
		f.endAll(job.Completed, "")
		f.advance(poll)
		got := f.get(sc.ID)
		wantStatus(t, got, scan.Completed)
		wantNotBlocked(t, got)
		if r := rounds(f.prober, sc.ID); !reflect.DeepEqual(r, []egress.ProbeRound{egress.ProbeStart}) {
			t.Errorf("the direct scan was probed %v, want at its start alone", r)
		}
		if calls := f.torProber.probed(); len(calls) != 0 || f.tor.callCount() != 0 {
			t.Errorf("a direct scan asked the Tor egress %+v and Tor %d times, want neither", calls, f.tor.callCount())
		}

		f.prober.fail(egress.ProbeStart, errors.New("write probe request /scope/probe.json: no space left on device"))
		failed := f.start(st.ID, job.Safe, false, nil)
		if jobs := f.dir(zap.Name).submitted(); jobs[len(jobs)-1].ScanID != failed.ID {
			t.Fatalf("zap's jobs = %+v, want one of the scan whose probe failed", jobs)
		}
		f.endAll(job.Completed, "")
		f.advance(poll)
		wantStatus(t, f.get(failed.ID), scan.Completed)
		wantNotBlocked(t, f.get(failed.ID))

		f.prober.fail(egress.ProbeStart, nil)
		f.prober.hold(egress.ProbeStart)
		held := f.start(st.ID, job.Safe, false, nil)
		f.advance(probeWait - time.Second)
		wantNoJob(t, f, held.ID)
		f.advance(time.Second)
		if jobs := f.dir(zap.Name).submitted(); jobs[len(jobs)-1].ScanID != held.ID {
			t.Fatalf("zap's jobs = %+v, want one of the scan whose probe never answered", jobs)
		}
	})
}

// R28: a direct scan none of whose start URLs egress could reach fails before
// any scanner runs, as a Tor scan does, since its scanners would only retry
// against egress's refusals until their deadlines. The error, which is its
// blocked reason too, names what egress found of each start URL's host, once
// a host. R30: only a reason egress found at the network level counts, a name
// that does not resolve, an address that is not public or a host no dial
// reached. A start URL whose host took the connection and gave the probe no
// answer, as a server with TLS the probe cannot speak does, may still answer
// the scanners, so that scan runs, and so does one a start URL answered.
func TestDirectScanWhoseStartURLsNoneAnsweredFails(t *testing.T) {
	noAnswer := func(url, reason string) egress.ProbeResult {
		return egress.ProbeResult{URL: url, Blocked: true, Reason: reason}
	}
	cases := []struct {
		name    string
		urls    []string
		results []egress.ProbeResult
		msg     string
	}{
		{
			"an address that is not public", []string{"https://10.0.0.5/"},
			[]egress.ProbeResult{noAnswer("https://10.0.0.5/", egress.ReasonPrivate)},
			"No start URL answered: Outrider scans public addresses only, and 10.0.0.5 is not public.",
		},
		{
			"a name at an address that is not public", []string{"https://beast.example.net/"},
			[]egress.ProbeResult{noAnswer("https://beast.example.net/", egress.ReasonPrivate)},
			"No start URL answered: Outrider scans public addresses only, and beast.example.net is at an address that is not public.",
		},
		{
			"a name that does not resolve", []string{shopURL},
			[]egress.ProbeResult{noAnswer(shopURL, egress.ReasonResolve)},
			"No start URL answered: shop.example could not be resolved.",
		},
		{
			"a host egress could not reach", []string{shopURL, accountURL},
			[]egress.ProbeResult{noAnswer(shopURL, egress.ReasonUnreachable), noAnswer(accountURL, egress.ReasonUnreachable)},
			"No start URL answered: shop.example could not be reached.",
		},
		{
			"two hosts", []string{shopURL, "https://10.0.0.5/"},
			[]egress.ProbeResult{noAnswer(shopURL, egress.ReasonResolve), noAnswer("https://10.0.0.5/", egress.ReasonPrivate)},
			"No start URL answered: shop.example could not be resolved. " +
				"Outrider scans public addresses only, and 10.0.0.5 is not public.",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newFixture(t)
				f.runWorker()
				f.prober.answer(egress.ProbeStart, c.results...)
				sc := f.start(f.site("Shop", c.urls...).ID, job.Safe, false, nil)

				got := f.get(sc.ID)
				if got.Status != scan.Failed || got.Error != c.msg {
					t.Fatalf("scan = %v %q, want failed with %q", got.Status, got.Error, c.msg)
				}
				wantBlocked(t, got, c.msg)
				wantNoJob(t, f, sc.ID)
				if f.scope.live() {
					t.Error("the direct scope is still published after the scan ended")
				}
			})
		})
	}

	runs := []struct {
		name    string
		urls    []string
		results []egress.ProbeResult
	}{
		{"one start URL answered", []string{shopURL, accountURL}, []egress.ProbeResult{noAnswer(accountURL, egress.ReasonUnreachable)}},
		{"a start URL that took the connection and gave no answer", []string{shopURL}, []egress.ProbeResult{noAnswer(shopURL, "no answer")}},
		{
			"an unreachable start URL beside one that gave no answer", []string{shopURL, accountURL},
			[]egress.ProbeResult{noAnswer(shopURL, egress.ReasonUnreachable), noAnswer(accountURL, "no answer")},
		},
	}
	for _, c := range runs {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newFixture(t)
				f.runWorker()
				f.prober.answer(egress.ProbeStart, c.results...)
				sc := f.start(f.site("Shop", c.urls...).ID, job.Safe, false, nil)
				if jobs := f.dir(zap.Name).submitted(); len(jobs) != 1 || jobs[0].ScanID != sc.ID {
					t.Fatalf("zap's jobs = %+v, want one of the scan", jobs)
				}
				f.endAll(job.Completed, "")
				f.advance(poll)
				got := f.get(sc.ID)
				wantStatus(t, got, scan.Completed)
				wantNotBlocked(t, got)
			})
		})
	}
}

// Plan A R28, on both routes: a start URL whose answer redirects to a host
// and port the scan's scope does not admit leaves what it leads to unscanned:
// a host of another site, another host of the site, as www.shop.example
// while scanning shop.example, a port no start URL names, or a host whose
// name is not ASCII. The scan's page lists each among what cut coverage while
// the scan runs and once it ended, naming the start URL and the host, and the
// export does too. A redirect the probe followed to a page in scope is no cut
// at all.
func TestStartURLRedirectingOutOfScopeCutsCoverage(t *testing.T) {
	const (
		docsURL = "https://shop.example/docs"
		intlURL = "https://shop.example/intl"
		portURL = "https://shop.example/admin"
	)
	for _, route := range []scan.Route{scan.RouteDirect, scan.RouteTor} {
		t.Run(route.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newFixture(t)
				f.runWorker()
				a := f.api()
				p := f.prober
				if route == scan.RouteTor {
					p = f.torProber
				}
				p.answer(egress.ProbeStart,
					egress.ProbeResult{URL: shopURL, Status: http.StatusMovedPermanently, Location: "https://www.shop.example/"},
					egress.ProbeResult{URL: accountURL, Status: http.StatusFound, Location: "https://login.other.example:8443/sso?next=1"},
					egress.ProbeResult{URL: docsURL, Status: http.StatusOK, Location: "https://shop.example/docs/"},
					egress.ProbeResult{URL: intlURL, Status: http.StatusFound, Location: "https://bücher.shop.example/"},
					egress.ProbeResult{URL: portURL, Status: http.StatusFound, Location: "https://shop.example:8443/admin"},
				)
				sc := f.startOn(route, f.site("Shop", shopURL, accountURL, docsURL, intlURL, portURL).ID, job.Safe, false, nil)
				want := []refusedJSON{
					{Host: "bücher.shop.example", Port: 443, Reason: "the start URL " + intlURL + " redirects to this host"},
					{Host: "login.other.example", Port: 8443, Reason: "the start URL " + accountURL + " redirects to this host"},
					{Host: "shop.example", Port: 8443, Reason: "the start URL " + portURL + " redirects to this host"},
					{Host: "www.shop.example", Port: 443, Reason: "the start URL " + shopURL + " redirects to this host"},
				}
				if v := a.view(sc.ID); v.Status != "running" || !v.CoverageWarning || !reflect.DeepEqual(v.Refusals, want) ||
					len(v.OtherHosts) != 0 || len(v.ThirdParty) != 0 {
					t.Fatalf("while running, the view = %+v, want the warning and refusals %+v", v, want)
				}
				f.endAll(job.Completed, "")
				f.advance(poll)
				v := a.view(sc.ID)
				if v.Status != "completed" || !v.CoverageWarning || !reflect.DeepEqual(v.Refusals, want) || v.BlockedWarning {
					t.Fatalf("once ended, the view = %+v, want completed with the warning, refusals %+v and no block", v, want)
				}
				body := wantReport(t, a.do(http.MethodGet, scanPath(sc.ID)+"/export", ""))
				for _, row := range []string{
					"<h2>Coverage cut short</h2>",
					`<td class="url">login.other.example</td><td>8443</td><td>the start URL ` + accountURL + ` redirects to this host</td>`,
					`<td class="url">bücher.shop.example</td><td>443</td><td>the start URL ` + intlURL + ` redirects to this host</td>`,
					`<td class="url">www.shop.example</td><td>443</td><td>the start URL ` + shopURL + ` redirects to this host</td>`,
				} {
					if !strings.Contains(body, row) {
						t.Errorf("the export lacks %s", row)
					}
				}
			})
		})
	}
}

// R29: a scan's view lists the site's other hosts as a hint only once its
// start probe has put every start URL's redirect on record. That takes a scan
// without a session, whose probe carries no session either, and an answer to
// every start URL, on either route. Any other scan reads as not checked.
func TestStartProbeMarksRedirectsCheckedOnlyWhenEveryStartURLAnswered(t *testing.T) {
	cases := []struct {
		name    string
		route   scan.Route
		session job.Headers
		answers []egress.ProbeResult
		fail    error
		checked bool
	}{
		{name: "a direct scan every start URL answered", route: scan.RouteDirect, checked: true},
		{name: "a Tor scan every start URL answered", route: scan.RouteTor, checked: true},
		{name: "a scan with a session", route: scan.RouteDirect, session: job.Headers{{Name: "Cookie", Value: "sid=abcdef"}}},
		{
			name: "a direct scan one start URL did not answer", route: scan.RouteDirect,
			answers: []egress.ProbeResult{{URL: accountURL, Blocked: true, Reason: "no answer"}},
		},
		{
			name: "a direct scan whose probe failed", route: scan.RouteDirect,
			fail: errors.New("write probe request /scope/probe.json: no space left on device"),
		},
		// A wall's page hides where the site would have sent the probe.
		{name: "a direct scan one start URL challenged", route: scan.RouteDirect, answers: []egress.ProbeResult{challenged(accountURL)}},
		{
			name: "a direct scan one start URL answered 429", route: scan.RouteDirect,
			answers: []egress.ProbeResult{{URL: accountURL, Status: http.StatusTooManyRequests}},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newFixture(t)
				f.runWorker()
				p := f.prober
				if tc.route == scan.RouteTor {
					p = f.torProber
				}
				p.answer(egress.ProbeStart, tc.answers...)
				if tc.fail != nil {
					p.fail(egress.ProbeStart, tc.fail)
				}
				sc := f.startOn(tc.route, f.site("Shop", shopURL, accountURL).ID, job.Safe, false, tc.session)
				if got := f.get(sc.ID); got.Status != scan.Running || got.RedirectsChecked != tc.checked {
					t.Fatalf("the scan reads %+v, want it running with its redirects checked %v", got, tc.checked)
				}
				f.endAll(job.Completed, "")
				f.advance(poll)
				if got := f.get(sc.ID); got.Status != scan.Completed || got.RedirectsChecked != tc.checked {
					t.Fatalf("once ended the scan reads %+v, want it completed with its redirects checked %v", got, tc.checked)
				}
			})
		})
	}
}

// Fix round 1: the start probe can take up to the probe wait, and a cancel
// that comes meanwhile ends the scan cancelled before any job is written,
// with its scope cleared, on either route, an Attack scan included.
func TestCancelDuringTheStartProbeWritesNoJob(t *testing.T) {
	for _, route := range []scan.Route{scan.RouteDirect, scan.RouteTor} {
		t.Run(route.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newFixture(t)
				f.runWorker()
				p := f.prober
				if route == scan.RouteTor {
					p = f.torProber
				}
				p.hold(egress.ProbeStart)
				sc := f.startOn(route, f.site("Shop", shopURL).ID, job.Attack, true, nil)
				f.cancel(sc.ID)
				wantStatus(t, f.get(sc.ID), scan.Running)
				p.release(egress.ProbeStart)
				synctest.Wait()

				got := f.get(sc.ID)
				wantStatus(t, got, scan.Cancelled)
				for _, n := range names {
					wantRun(t, got, n, scan.RunCancelled)
				}
				wantNoJob(t, f, sc.ID)
				if f.scope.live() || f.torScope.live() {
					t.Errorf("after the cancel the direct scope is live %v and the Tor scope %v", f.scope.live(), f.torScope.live())
				}
				if r := rounds(p, sc.ID); !reflect.DeepEqual(r, []egress.ProbeRound{egress.ProbeStart}) {
					t.Errorf("the cancelled scan was probed %v, want at its start alone", r)
				}
			})
		})
	}
}

// R30: a cancel that comes while a start probe runs wins over the failure the
// probe then finds, on either route, as a cancel a moment sooner would have:
// the scan ends cancelled, with no job written and its scopes cleared.
func TestCancelDuringAFailingStartProbeEndsCancelled(t *testing.T) {
	for _, route := range []scan.Route{scan.RouteDirect, scan.RouteTor} {
		t.Run(route.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newFixture(t)
				f.runWorker()
				p, none := f.prober, egress.ProbeResult{URL: shopURL, Blocked: true, Reason: egress.ReasonUnreachable}
				if route == scan.RouteTor {
					p, none = f.torProber, noAnswerThroughTor(shopURL)
				}
				p.answer(egress.ProbeStart, none)
				p.hold(egress.ProbeStart)
				sc := f.startOn(route, f.site("Shop", shopURL).ID, job.Safe, false, nil)
				f.cancel(sc.ID)
				wantStatus(t, f.get(sc.ID), scan.Running)
				p.release(egress.ProbeStart)
				synctest.Wait()

				got := f.get(sc.ID)
				if got.Status != scan.Cancelled || got.Error != "" {
					t.Fatalf("scan = %v %q, want cancelled with no error", got.Status, got.Error)
				}
				wantNoJob(t, f, sc.ID)
				if f.scope.live() || f.torScope.live() {
					t.Errorf("after the cancel the direct scope is live %v and the Tor scope %v", f.scope.live(), f.torScope.live())
				}
			})
		})
	}
}

// Fix round 1: a cancel that comes while a Tor scan's end probe runs ends the
// scan cancelled, as one a moment sooner would have, and what the probe found
// still counts.
func TestCancelDuringTheEndProbeEndsCancelled(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		f.runWorker()
		sc := f.startOn(scan.RouteTor, f.site("Shop", shopURL).ID, job.Safe, false, nil)
		f.torProber.hold(egress.ProbeEnd)
		f.torProber.answer(egress.ProbeEnd, challenged(shopURL))
		f.endAll(job.Completed, "")
		f.advance(poll)
		f.cancel(sc.ID)
		wantStatus(t, f.get(sc.ID), scan.Running)
		f.torProber.release(egress.ProbeEnd)
		synctest.Wait()

		got := f.get(sc.ID)
		wantStatus(t, got, scan.Cancelled)
		for _, n := range names {
			wantRun(t, got, n, scan.RunCompleted)
		}
		wantBlocked(t, got, "Blocked through Tor at the end: "+shopURL+".")
	})
}

// Fix round 1: a worker that stops while a Tor scan's end probe waits
// abandons the scan as any stop does. Its scopes are cleared and Tor gets new
// circuits, nothing is saved or recorded, and Recover fails it at the next
// start. The probe's failure under the stopped context adds no reason.
func TestStopDuringTheEndProbeLeavesTheScanForRecover(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		stop := f.runWorker()
		sc := f.startOn(scan.RouteTor, f.site("Shop", shopURL).ID, job.Safe, false, nil)
		f.torProber.hold(egress.ProbeEnd)
		f.endAll(job.Completed, "")
		f.advance(poll)
		stop()

		got := f.get(sc.ID)
		wantStatus(t, got, scan.Running)
		wantNotBlocked(t, got)
		if steps := f.rec.matching("refusals tor " + strconv.FormatInt(sc.ID, 10)); len(steps) != 0 {
			t.Errorf("the abandoned scan's refusals were saved: %v", steps)
		}
		if f.scope.live() || f.torScope.live() {
			t.Errorf("after the stop the direct scope is live %v and the Tor scope %v", f.scope.live(), f.torScope.live())
		}
		if newnym := f.rec.matching("tor newnym"); len(newnym) != 1 {
			t.Errorf("Tor got %v, want one NEWNYM at the stop", newnym)
		}
	})
}

// Fix round 1: the start stores a start URL's redirect out of the scan's scope
// at once, so the page lists it while the scan runs. When that store fails,
// the scan runs on, and its end stores the redirect.
func TestEndStoresTheRedirectsTheStartCouldNotStore(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		logs := captureLogs(t)
		f := newFixture(t)
		f.runWorker()
		a := f.api()
		exec(t, f.db, `CREATE TRIGGER refusals_fail BEFORE INSERT ON refusals BEGIN SELECT RAISE(ABORT, 'disk I/O error'); END`)
		f.prober.answer(egress.ProbeStart, egress.ProbeResult{
			URL: accountURL, Status: http.StatusFound, Location: "https://login.other.example/",
		})
		sc := f.start(f.site("Shop", shopURL, accountURL).ID, job.Safe, false, nil)
		const msg = "cannot store the start URLs' redirects out of the scan's scope, the scan's end tries again"
		if n := withMessage(logs.records(t), msg); n != 1 {
			t.Fatalf("%q logged %d times, want once", msg, n)
		}
		if v := a.view(sc.ID); v.Status != "running" || v.CoverageWarning || len(v.Refusals) != 0 {
			t.Fatalf("while running, the view = %+v, want nothing stored yet", v)
		}
		exec(t, f.db, `DROP TRIGGER refusals_fail`)
		f.endAll(job.Completed, "")
		f.advance(poll)

		want := []refusedJSON{{Host: "login.other.example", Port: 443, Reason: "the start URL " + accountURL + " redirects to this host"}}
		if v := a.view(sc.ID); v.Status != "completed" || !v.CoverageWarning || !reflect.DeepEqual(v.Refusals, want) {
			t.Fatalf("once ended, the view = %+v, want completed with the warning and refusals %+v", v, want)
		}
	})
}

// Fix round 1: a scan with a session is direct, and its probe carries no
// session, so a start URL that sends a visitor without one to an identity
// provider on another site cuts nothing. The scanners carry the session and
// are not sent there. The same start URLs scanned without a session cut
// coverage.
func TestSessionScanRecordsNoOffSiteRedirect(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		f.runWorker()
		a := f.api()
		f.prober.answer(egress.ProbeStart, egress.ProbeResult{
			URL: accountURL, Status: http.StatusFound, Location: "https://login.idp.example/authorize?client_id=shop",
		})
		st := f.site("Shop", shopURL, accountURL)
		sc := f.start(st.ID, job.Safe, false, job.Headers{{Name: "Cookie", Value: "sid=abcdef"}})
		if v := a.view(sc.ID); v.CoverageWarning || len(v.Refusals) != 0 {
			t.Fatalf("while the session scan runs, the view = %+v, want no cut", v)
		}
		f.endAll(job.Completed, "")
		f.advance(poll)
		if v := a.view(sc.ID); v.Status != "completed" || v.CoverageWarning || len(v.Refusals) != 0 {
			t.Fatalf("once the session scan ended, the view = %+v, want completed with no cut", v)
		}

		plain := f.start(st.ID, job.Safe, false, nil)
		if v := a.view(plain.ID); !v.CoverageWarning || len(v.Refusals) != 1 || v.Refusals[0].Host != "login.idp.example" {
			t.Fatalf("the scan without a session has the view %+v, want the redirect as its cut", v)
		}
	})
}

// Fix round 1: no start URL answering through Tor is no proof that the site
// refused Tor, since the site may drop Tor's connections or Tor may reach
// nothing, so the failure says that no start URL answered. When the site
// answered every start URL with a block, or one of them
// (TestTorScanBlockedAtStartEndsBeforeAnyJob), the design's words stand.
func TestTorScanWhoseStartURLsNoneAnsweredSaysSo(t *testing.T) {
	cases := []struct {
		name    string
		results []egress.ProbeResult
		msg     string
	}{
		{"none answered", []egress.ProbeResult{noAnswerThroughTor(shopURL), noAnswerThroughTor(accountURL)}, "No start URL answered through Tor"},
		{"every one challenged", []egress.ProbeResult{challenged(shopURL), challenged(accountURL)}, msgBlockedAtStart},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newFixture(t)
				f.runWorker()
				f.torProber.answer(egress.ProbeStart, c.results...)
				sc := f.startOn(scan.RouteTor, f.site("Shop", shopURL, accountURL).ID, job.Safe, false, nil)

				got := f.get(sc.ID)
				if got.Status != scan.Failed || got.Error != c.msg {
					t.Fatalf("scan = %v %q, want failed with %q", got.Status, got.Error, c.msg)
				}
				wantBlocked(t, got, c.msg)
				wantNoJob(t, f, sc.ID)
			})
		})
	}
}
