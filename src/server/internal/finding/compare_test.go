package finding_test

import (
	"testing"

	"outrider/internal/finding"
)

func rule(scanner, id string) finding.Finding {
	return finding.Finding{Scanner: scanner, RuleID: id, Host: "example.com", Title: scanner + " " + id, Severity: finding.Low}
}

func fingerprints(fs ...finding.Finding) map[string]bool {
	set := make(map[string]bool, len(fs))
	for i := range fs {
		set[fs[i].Fingerprint()] = true
	}
	return set
}

func assertSet(t *testing.T, name string, got, want map[string]bool) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("%s has %d fingerprints, want %d", name, len(got), len(want))
	}
	for fp := range want {
		if !got[fp] {
			t.Fatalf("%s lacks %s", name, fp)
		}
	}
}

func TestCompareNewAndFixed(t *testing.T) {
	kept, gone, added := rule("zap", "1"), rule("zap", "2"), rule("zap", "3")
	base := &finding.Baseline{Findings: []finding.Finding{kept, gone}, Completed: map[string]bool{"zap": true}}

	c := finding.Compare([]finding.Finding{kept, added}, map[string]bool{"zap": true}, base)
	if !c.HasBaseline {
		t.Fatal("HasBaseline is false")
	}
	assertSet(t, "New", c.New, fingerprints(added))
	assertSet(t, "Unknown", c.Unknown, nil)
	if len(c.Fixed) != 1 || c.Fixed[0].Fingerprint() != gone.Fingerprint() {
		t.Fatalf("Fixed = %+v, want only %+v", c.Fixed, gone)
	}
}

func TestCompareUnknownWhenAScannerDidNotComplete(t *testing.T) {
	kept := rule("nuclei", "kept")
	zapNow, zapBefore := rule("zap", "now"), rule("zap", "before")
	current := []finding.Finding{kept, zapNow}
	baseline := []finding.Finding{kept, zapBefore}

	for name, completed := range map[string]struct{ before, now map[string]bool }{
		"failed in the baseline": {
			before: map[string]bool{"nuclei": true, "zap": false},
			now:    map[string]bool{"nuclei": true, "zap": true},
		},
		"failed now": {
			before: map[string]bool{"nuclei": true, "zap": true},
			now:    map[string]bool{"nuclei": true},
		},
	} {
		t.Run(name, func(t *testing.T) {
			base := &finding.Baseline{Findings: baseline, Completed: completed.before}
			c := finding.Compare(current, completed.now, base)
			if !c.HasBaseline {
				t.Fatal("HasBaseline is false")
			}
			assertSet(t, "Unknown", c.Unknown, fingerprints(zapNow))
			assertSet(t, "New", c.New, nil)
			if len(c.Fixed) != 0 {
				t.Fatalf("Fixed = %+v, want none", c.Fixed)
			}
		})
	}
}

func TestCompareWithoutBaseline(t *testing.T) {
	c := finding.Compare([]finding.Finding{rule("zap", "1")}, map[string]bool{"zap": true}, nil)
	if c.HasBaseline {
		t.Fatal("HasBaseline is true without a baseline")
	}
	if len(c.New) != 0 || len(c.Unknown) != 0 || len(c.Fixed) != 0 {
		t.Fatalf("got New %v, Unknown %v, Fixed %v, want all empty", c.New, c.Unknown, c.Fixed)
	}
}
