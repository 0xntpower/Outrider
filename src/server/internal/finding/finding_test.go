package finding_test

import (
	"strconv"
	"testing"

	"outrider/internal/finding"
)

func TestSeverityText(t *testing.T) {
	for _, name := range []string{"info", "low", "medium", "high", "critical"} {
		t.Run(name, func(t *testing.T) {
			s, err := finding.ParseSeverity(name)
			if err != nil {
				t.Fatalf("ParseSeverity(%q): %v", name, err)
			}
			if got := s.String(); got != name {
				t.Fatalf("String() = %q, want %q", got, name)
			}
			text, err := s.MarshalText()
			if err != nil {
				t.Fatalf("MarshalText: %v", err)
			}
			if string(text) != name {
				t.Fatalf("MarshalText() = %q, want %q", text, name)
			}
			var back finding.Severity
			if err := back.UnmarshalText(text); err != nil {
				t.Fatalf("UnmarshalText(%q): %v", text, err)
			}
			if back != s {
				t.Fatalf("UnmarshalText(%q) = %v, want %v", text, back, s)
			}
		})
	}

	if _, err := finding.ParseSeverity("severe"); err == nil {
		t.Fatal(`ParseSeverity("severe") succeeded`)
	}
	var s finding.Severity
	if err := s.UnmarshalText([]byte("severe")); err == nil {
		t.Fatal(`UnmarshalText("severe") succeeded`)
	}
	if _, err := s.MarshalText(); err == nil {
		t.Fatal("MarshalText of the unset severity succeeded")
	}

	ascending := []finding.Severity{finding.Info, finding.Low, finding.Medium, finding.High, finding.Critical}
	for i := 1; i < len(ascending); i++ {
		if ascending[i] <= ascending[i-1] {
			t.Fatalf("%v is not above %v", ascending[i], ascending[i-1])
		}
	}
}

func TestFingerprint(t *testing.T) {
	base := finding.Finding{Scanner: "zap", RuleID: "10020", Host: "Example.COM"}
	fp := base.Fingerprint()
	if len(fp) != 64 {
		t.Fatalf("fingerprint %q is not hex SHA-256", fp)
	}

	dotted := base
	dotted.Host = "example.com."
	if got := dotted.Fingerprint(); got != fp {
		t.Fatalf("example.com. and Example.COM fingerprint differently: %s, %s", got, fp)
	}

	located := base
	located.Locations = []finding.Location{{URL: "https://example.com/a", Method: "GET", Param: "q", Evidence: "x"}}
	located.LocationCount = 1
	if got := located.Fingerprint(); got != fp {
		t.Fatal("locations changed the fingerprint")
	}

	otherRule := base
	otherRule.RuleID = "10021"
	otherScanner := base
	otherScanner.Scanner = "nuclei"
	// Without a separator these two would hash the same bytes.
	shifted := finding.Finding{Scanner: "zap", RuleID: "1", Host: "0.example.com"}
	unshifted := finding.Finding{Scanner: "zap", RuleID: "10", Host: ".example.com"}
	for name, pair := range map[string][2]finding.Finding{
		"rule id":   {base, otherRule},
		"scanner":   {base, otherScanner},
		"separator": {shifted, unshifted},
	} {
		if pair[0].Fingerprint() == pair[1].Fingerprint() {
			t.Errorf("a different %s gives the same fingerprint", name)
		}
	}
}

func header(url string) finding.Finding {
	return finding.Finding{
		Scanner:       "zap",
		RuleID:        "10020",
		Host:          "example.com",
		Title:         "Missing anti-clickjacking header",
		Severity:      finding.Medium,
		Locations:     []finding.Location{{URL: url, Method: "GET"}},
		LocationCount: 1,
	}
}

func TestCollapseMergesOneRuleAcrossURLs(t *testing.T) {
	urls := []string{"https://example.com/a", "https://example.com/b", "https://example.com/c"}
	in := make([]finding.Finding, 0, len(urls))
	for _, u := range urls {
		in = append(in, header(u))
	}

	out := finding.Collapse(in)
	if len(out) != 1 {
		t.Fatalf("got %d findings, want 1", len(out))
	}
	if out[0].LocationCount != 3 {
		t.Fatalf("LocationCount = %d, want 3", out[0].LocationCount)
	}
	if len(out[0].Locations) != 3 {
		t.Fatalf("got %d locations, want 3", len(out[0].Locations))
	}
	for i, u := range urls {
		if got := out[0].Locations[i].URL; got != u {
			t.Errorf("location %d is %q, want %q", i, got, u)
		}
	}
}

func TestCollapseDedupesLocations(t *testing.T) {
	first := header("https://example.com/a")
	first.Locations[0].Param = "q"
	again := header("https://example.com/a")
	again.Locations[0].Param = "q"
	again.Locations[0].Evidence = "seen again"
	otherParam := header("https://example.com/a")
	otherParam.Locations[0].Param = "p"

	out := finding.Collapse([]finding.Finding{first, again, otherParam})
	if len(out) != 1 {
		t.Fatalf("got %d findings, want 1", len(out))
	}
	if out[0].LocationCount != 2 || len(out[0].Locations) != 2 {
		t.Fatalf("got %d locations counted %d, want 2 counted 2", len(out[0].Locations), out[0].LocationCount)
	}
}

func TestCollapseCapsLocations(t *testing.T) {
	in := make([]finding.Finding, 0, 250)
	for i := range 250 {
		in = append(in, header("https://example.com/p"+strconv.Itoa(i)))
	}

	out := finding.Collapse(in)
	if len(out) != 1 {
		t.Fatalf("got %d findings, want 1", len(out))
	}
	if len(out[0].Locations) != finding.MaxLocations || out[0].LocationCount != 250 {
		t.Fatalf("got %d locations counted %d, want %d counted 250", len(out[0].Locations), out[0].LocationCount, finding.MaxLocations)
	}

	again := finding.Collapse(out)
	if len(again[0].Locations) != finding.MaxLocations || again[0].LocationCount != 250 {
		t.Fatalf("collapsing again gave %d locations counted %d, want %d counted 250", len(again[0].Locations), again[0].LocationCount, finding.MaxLocations)
	}
}

func TestCollapseKeepsHighestSeverityAndSorts(t *testing.T) {
	nuclei := func(id, host, title string, sev finding.Severity) finding.Finding {
		return finding.Finding{Scanner: "nuclei", RuleID: id, Host: host, Title: title, Severity: sev}
	}
	in := []finding.Finding{
		nuclei("b", "b.example", "B", finding.Medium),
		nuclei("x", "x.example", "X as low", finding.Low),
		nuclei("b", "a.example", "B", finding.Medium),
		nuclei("z", "z.example", "Z", finding.Critical),
		nuclei("x", "X.example.", "X as high", finding.High),
		nuclei("a", "z.example", "A", finding.Medium),
		nuclei("x", "x.example", "X as medium", finding.Medium),
	}

	out := finding.Collapse(in)
	want := []struct {
		title    string
		host     string
		severity finding.Severity
	}{
		{"Z", "z.example", finding.Critical},
		{"X as high", "x.example", finding.High},
		{"A", "z.example", finding.Medium},
		{"B", "a.example", finding.Medium},
		{"B", "b.example", finding.Medium},
	}
	if len(out) != len(want) {
		t.Fatalf("got %d findings, want %d", len(out), len(want))
	}
	for i, w := range want {
		got := out[i]
		if got.Title != w.title || got.Host != w.host || got.Severity != w.severity {
			t.Errorf("finding %d = %q on %q at %v, want %q on %q at %v", i, got.Title, got.Host, got.Severity, w.title, w.host, w.severity)
		}
	}
}

func TestCollapseMarksPartial(t *testing.T) {
	cut := header("https://example.com/a")
	cut.Partial = true
	whole := header("https://example.com/b")
	elsewhere := header("https://example.org/a")
	elsewhere.Host = "example.org"

	out := finding.Collapse([]finding.Finding{cut, whole, elsewhere})
	if len(out) != 2 {
		t.Fatalf("got %d findings, want 2", len(out))
	}
	for _, f := range out {
		if want := f.Host == "example.com"; f.Partial != want {
			t.Errorf("finding on %s: Partial = %v, want %v", f.Host, f.Partial, want)
		}
	}
}
