package testssl_test

import (
	"bufio"
	"bytes"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"outrider/internal/finding"
	"outrider/internal/scanner/job"
	"outrider/internal/scanner/runner"
	"outrider/internal/scanner/testssl"
)

const proxy = "http://outrider-egress:3128"

func testJob(urls ...string) job.Job {
	return job.Job{
		ID:       "7-testssl",
		ScanID:   7,
		Scanner:  testssl.Name,
		Level:    job.Safe,
		URLs:     urls,
		Proxy:    proxy,
		Deadline: time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC),
		Rate:     job.Rate{RequestsPerSecond: 20, Concurrency: 4},
	}
}

// hasPair reports whether args holds flag directly followed by value.
func hasPair(args []string, flag, value string) bool {
	for i := range len(args) - 1 {
		if args[i] == flag && args[i+1] == value {
			return true
		}
	}
	return false
}

func TestCommandUsesProxyAndProxyDNS(t *testing.T) {
	work := t.TempDir()
	j := testJob("https://site.example/")
	j.Headers = job.Headers{{Name: "Cookie", Value: "session=s3cr3t"}}
	cmd, err := testssl.New().Command(t.Context(), j, work)
	if err != nil {
		t.Fatalf("Command: %v", err)
	}
	if cmd.Args[0] != "testssl.sh" || cmd.Dir != work {
		t.Fatalf("command %q in %q, want testssl.sh in the work directory %q", cmd.Args[0], cmd.Dir, work)
	}
	args := cmd.Args[1:]
	for _, pair := range [][2]string{
		// Every connection goes through egress, which also resolves the
		// target's name, since the scan network resolves none.
		{"--proxy", "outrider-egress:3128"},
		{"--ip", "proxy"},
		{"--nodns", "min"},
		{"--color", "0"},
		{"--jsonfile", work},
		{"--file", filepath.Join(work, "targets.txt")},
	} {
		if !hasPair(args, pair[0], pair[1]) {
			t.Errorf("args %q lack %s %s", args, pair[0], pair[1])
		}
	}
	if !slices.Contains(args, "--quiet") {
		t.Errorf("args %q lack --quiet", args)
	}
	targets, err := os.ReadFile(filepath.Join(work, "targets.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(args, " ")+string(targets), "s3cr3t") {
		t.Fatal("the session reached testssl.sh's command line or its targets")
	}
}

// A testssl.sh job is one step, testssl.sh's run over the job's TLS hosts, to
// the job's deadline.
func TestStepsAreTheWholeJob(t *testing.T) {
	j := testJob("https://site.example/", "https://other.example:8443/")
	steps, err := testssl.New().Steps(j)
	if err != nil {
		t.Fatalf("Steps: %v", err)
	}
	if len(steps) != 1 || steps[0].Name != "testssl.sh" || steps[0].Share != 1 {
		t.Fatalf("steps = %+v, want one named testssl.sh with a share of 1", steps)
	}
	work := t.TempDir()
	got, err := steps[0].Command(t.Context(), work, j.Deadline)
	if err != nil {
		t.Fatalf("the step's Command: %v", err)
	}
	want, err := testssl.New().Command(t.Context(), j, work)
	if err != nil {
		t.Fatalf("Command: %v", err)
	}
	if got.Path != want.Path || !slices.Equal(got.Args, want.Args) || got.Dir != want.Dir || !slices.Equal(got.Env, want.Env) {
		t.Fatalf("the step runs %q %q in %q, want Command's %q %q in %q", got.Path, got.Args, got.Dir, want.Path, want.Args, want.Dir)
	}
}

// testssl.sh runs the same checks at both levels, as the contract tests'
// expect.toml says: a Safe and an Attack job get the same command.
func TestCommandIsTheSameAtBothLevels(t *testing.T) {
	work := t.TempDir()
	command := func(level job.Level) *exec.Cmd {
		j := testJob("https://site.example/", "https://other.example:8443/")
		j.Level = level
		cmd, err := testssl.New().Command(t.Context(), j, work)
		if err != nil {
			t.Fatalf("Command at %v: %v", level, err)
		}
		return cmd
	}
	s, a := command(job.Safe), command(job.Attack)
	if s.Path != a.Path || !slices.Equal(s.Args, a.Args) || s.Dir != a.Dir || !slices.Equal(s.Env, a.Env) {
		t.Fatalf("Safe runs %q %q in %q, Attack %q %q in %q", s.Path, s.Args, s.Dir, a.Path, a.Args, a.Dir)
	}
}

// job.Job.ProxyAddress's tests hold every proxy it refuses.
func TestCommandRefusesABadProxy(t *testing.T) {
	j := testJob("https://site.example/")
	j.Proxy = "outrider-egress:3128"
	if _, err := testssl.New().Command(t.Context(), j, t.TempDir()); err == nil {
		t.Errorf("Command accepted the proxy %q", j.Proxy)
	}
}

func TestCommandOneRunPerTLSHost(t *testing.T) {
	work := t.TempDir()
	j := testJob(
		"https://a.example/",
		"https://a.example/login?next=/",
		"https://A.Example.:443/x",
		"https://a.example:8443/",
		"https://a.example:08443/",
		"http://b.example/",
		"https://[2001:db8::1]/",
		"https://c.example/",
	)
	cmd, err := testssl.New().Command(t.Context(), j, work)
	if err != nil {
		t.Fatalf("Command: %v", err)
	}
	// One testssl.sh over every target, one after the other.
	if !hasPair(cmd.Args, "--mode", "serial") {
		t.Errorf("args %q do not run the targets in sequence", cmd.Args)
	}
	got, err := os.ReadFile(filepath.Join(work, "targets.txt"))
	if err != nil {
		t.Fatal(err)
	}
	want := "a.example:443\na.example:8443\n[2001:db8::1]:443\nc.example:443\n"
	if string(got) != want {
		t.Fatalf("targets.txt = %q, want %q", got, want)
	}
}

// job.ParseStartURL's tests hold every start URL it refuses. The host that
// would read as an option here shows its error gets through.
func TestCommandRefusesABadStartURL(t *testing.T) {
	const u = "https://-ol/"
	if _, err := testssl.New().Command(t.Context(), testJob(u), t.TempDir()); err == nil {
		t.Errorf("Command accepted the start URL %q", u)
	}
}

// A job without an https URL has nothing for testssl.sh to test. It completes
// with no findings, and its phase says why.
func TestCommandWithoutHTTPSStartURL(t *testing.T) {
	a := testssl.New()
	work := t.TempDir()
	cmd, err := a.Command(t.Context(), testJob("http://site.example/"), work)
	if err != nil {
		t.Fatalf("Command: %v", err)
	}
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("run %q: %v", cmd.Args, err)
	}
	if !a.ExitOK(cmd.ProcessState.ExitCode()) {
		t.Fatalf("exit %d is not OK", cmd.ProcessState.ExitCode())
	}
	phase := ""
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		if p := a.Progress(sc.Text()); p != "" {
			phase = p
		}
	}
	if phase != "no HTTPS start URL" {
		t.Fatalf("phase = %q, want %q", phase, "no HTTPS start URL")
	}
	found, err := a.Findings(t.Context(), testJob("http://site.example/"), work)
	if err != nil || len(found) != 0 {
		t.Fatalf("Findings = %v, %v, want none", found, err)
	}
}

func TestExitOK(t *testing.T) {
	// testssl.sh's man page: 0 is a clean run, 1 and up count the ambiguous
	// results and errors of a run that finished, and 242 to 255 are the
	// errors that stopped it.
	for code, want := range map[int]bool{
		0: true, 1: true, 7: true, 241: true,
		242: false, 246: false, 250: false, 254: false, 255: false,
	} {
		if got := testssl.New().ExitOK(code); got != want {
			t.Errorf("ExitOK(%d) = %v, want %v", code, got, want)
		}
	}
}

func TestProgress(t *testing.T) {
	for line, want := range map[string]string{
		" Start 2026-12-03 02:29:23        -->> testtarget:443 <<--":                   "testing testtarget:443",
		" Testing protocols via sockets except NPN+ALPN ":                              "testing protocols via sockets except NPN+ALPN",
		" Testing vulnerabilities ":                                                    "testing vulnerabilities",
		" Running client simulations (HTTP) via sockets ":                              "running client simulations (HTTP) via sockets",
		" Rating (experimental) ":                                                      "rating (experimental)",
		" TLS 1      offered (deprecated)":                                             "",
		" Done 2026-12-03 02:31:02 [ 102s] -->> testtarget:443 <<--":                   "",
		"====== Running in file batch mode with file=\"/job/work/targets.txt\" ======": "",
		"/usr/local/bin/testssl.sh --quiet --color 0 --warnings=batch testtarget:443":  "",
	} {
		if got := testssl.New().Progress(line); got != want {
			t.Errorf("Progress(%q) = %q, want %q", line, got, want)
		}
	}
}

// fakeTool puts a testssl.sh that runs script on PATH.
func fakeTool(t *testing.T, script string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "testssl.sh"), []byte("#!/bin/sh\n"+script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
}

func TestVersionReadsTheBanner(t *testing.T) {
	// The banner as testssl.sh 3.2.5 prints it with colour off. --version
	// must stand alone, so colour can go off only through the environment.
	fakeTool(t, `if [ "$1" = --version ] && [ "$#" = 1 ] && [ "$COLOR" = 0 ]
then
  echo
  echo "#####################################################################"
  echo "  testssl.sh version 3.2.5 from https://testssl.sh/"
  echo
  echo "  This program is free software. Distribution and modification under"
  echo "#####################################################################"
  echo
  echo " Using OpenSSL 1.0.2-bad (Mar 28 2025)  [~179 ciphers]"
  exit 0
fi
exit 254
`)
	a := testssl.New()
	v, err := a.Version(t.Context())
	if err != nil || v != "3.2.5" {
		t.Fatalf("Version = %q, %v, want 3.2.5", v, err)
	}
	if err := a.Check(t.Context()); err != nil {
		t.Fatalf("Check: %v", err)
	}
}

func TestCheckFailsWhenTheToolDoesNotRun(t *testing.T) {
	for name, script := range map[string]string{
		"exits with an error": "echo 'Fatal error: bash version' >&2\nexit 255\n",
		"prints no version":   "echo hello\n",
	} {
		t.Run(name, func(t *testing.T) {
			fakeTool(t, script)
			if err := testssl.New().Check(t.Context()); err == nil {
				t.Fatal("Check passed")
			}
		})
	}
}

// workWith returns a work directory holding the named fixtures, recorded from
// testssl.sh 3.2.5 runs through egress in the contract test stack, and the
// targets list Command writes beside them.
func workWith(t *testing.T, fixtures ...string) string {
	t.Helper()
	work := t.TempDir()
	if err := os.WriteFile(filepath.Join(work, "targets.txt"), []byte("testtarget:443\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, name := range fixtures {
		b, err := os.ReadFile(filepath.Join("testdata", name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(work, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return work
}

func byRule(found []finding.Finding) map[string]finding.Finding {
	rules := make(map[string]finding.Finding, len(found))
	for i := range found {
		rules[found[i].RuleID] = found[i]
	}
	return rules
}

// The fixture is a Safe job's full run against the test target.
func TestFindingsFromFixture(t *testing.T) {
	warnings(t)
	work := workWith(t, "testtarget_p443.json")
	found, err := testssl.New().Findings(t.Context(), testJob("https://testtarget/"), work)
	if err != nil {
		t.Fatalf("Findings: %v", err)
	}
	counts := map[finding.Severity]int{}
	for i := range found {
		f := &found[i]
		counts[f.Severity]++
		loc := []finding.Location{{URL: "https://testtarget:443", Evidence: f.Locations[0].Evidence}}
		if f.Scanner != "testssl" || f.Host != "testtarget" || f.LocationCount != 0 || !reflect.DeepEqual(f.Locations, loc) {
			t.Errorf("finding %+v is not one location on https://testtarget:443", f)
		}
	}
	// The fixture's entries rated LOW and above. OK, INFO and WARN make none.
	want := map[finding.Severity]int{finding.Critical: 12, finding.High: 2, finding.Medium: 3, finding.Low: 34}
	if !reflect.DeepEqual(counts, want) {
		t.Errorf("severities %v, want %v", counts, want)
	}

	rules := byRule(found)
	cve := "https://www.cve.org/CVERecord?id="
	for _, w := range []finding.Finding{
		{RuleID: "TLS1", Severity: finding.Low, Title: "TLS1: offered (deprecated)"},
		{RuleID: "TLS1_1", Severity: finding.Low, Title: "TLS1_1: offered (deprecated)"},
		{RuleID: "cipherlist_aNULL", Severity: finding.Critical, Title: "cipherlist_aNULL: offered", CWE: 327},
		{RuleID: "cert_chain_of_trust", Severity: finding.Critical, Title: "cert_chain_of_trust: failed (chain incomplete)."},
		{RuleID: "cert_extlifeSpan", Severity: finding.High, Title: "cert_extlifeSpan: 3650 days"},
		{RuleID: "HSTS", Severity: finding.Low, Title: "HSTS: not offered"},
		{
			RuleID: "LUCKY13", Severity: finding.Low, CWE: 310,
			Title:      "LUCKY13: potentially vulnerable, uses obsolete TLS CBC ciphers",
			References: []string{cve + "CVE-2013-0169"},
		},
		{
			RuleID: "BEAST_CBC_TLS1", Severity: finding.Medium, CWE: 20,
			Title:      "BEAST_CBC_TLS1: ECDHE-RSA-AES256-SHA AECDH-AES256-SHA AES256-SHA CAMELLIA256-SHA ECDHE-RSA-AES128-SHA AECDH-AES128-SHA AES128-SHA CAMELLIA128-SHA",
			References: []string{cve + "CVE-2011-3389"},
		},
		// The tool aligns its columns with runs of spaces.
		{
			RuleID: "cipher-tls1_xc014", Severity: finding.Low,
			Title: "cipher-tls1_xc014: TLSv1 xc014 ECDHE-RSA-AES256-SHA ECDH 521 AES 256 TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
		},
	} {
		got, ok := rules[w.RuleID]
		if !ok {
			t.Errorf("no finding of rule %s", w.RuleID)
			continue
		}
		evidence := strings.TrimPrefix(w.Title, w.RuleID+": ")
		if got.Severity != w.Severity || got.Title != w.Title || got.CWE != w.CWE ||
			!slices.Equal(got.References, w.References) || got.Locations[0].Evidence != evidence {
			t.Errorf("rule %s = %+v, want %+v with evidence %q", w.RuleID, got, w, evidence)
		}
	}
	for _, rule := range []string{"SSLv2", "service", "NPN", "ALPN", "scanTime"} {
		if _, ok := rules[rule]; ok {
			t.Errorf("rule %s, rated OK, INFO or WARN, made a finding", rule)
		}
	}
}

// warnings captures what the default logger logs at warn and above.
func warnings(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn})))
	t.Cleanup(func() { slog.SetDefault(old) })
	return &buf
}

// entry is one result in testssl.sh's flat JSON format.
func entry(id, severity, cve, cwe, text string) string {
	return `{"id": "` + id + `", "ip": "site.example/site.example", "port": "8443", "severity": "` + severity +
		`", "cve": "` + cve + `", "cwe": "` + cwe + `", "finding": "` + text + `"}`
}

func writeResults(t *testing.T, work string, entries ...string) {
	t.Helper()
	doc := "[\n" + strings.Join(entries, "\n,") + "\n]\n"
	if err := os.WriteFile(filepath.Join(work, "site.example_p8443-20261203-0300.json"), []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestSeverityMapping(t *testing.T) {
	logged := warnings(t)
	work := t.TempDir()
	writeResults(t, work,
		entry("crit", "CRITICAL", "", "", "c"),
		entry("high", "HIGH", "CVE-2016-2183 CVE-2016-6329", "CWE-327", "h"),
		entry("med", "MEDIUM", "", "", "m"),
		entry("low", "LOW", "", "", "l"),
		entry("ok", "OK", "", "", "o"),
		entry("info", "INFO", "", "", "i"),
		entry("debug", "DEBUG", "", "", "d"),
		entry("ALPN", "WARN", "", "", "not tested as proxies do not support proxying it"),
	)
	found, err := testssl.New().Findings(t.Context(), testJob("https://site.example:8443/"), work)
	if err != nil {
		t.Fatalf("Findings: %v", err)
	}
	got := map[string]finding.Severity{}
	for i := range found {
		got[found[i].RuleID] = found[i].Severity
	}
	want := map[string]finding.Severity{"crit": finding.Critical, "high": finding.High, "med": finding.Medium, "low": finding.Low}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("severities %v, want %v", got, want)
	}
	high := byRule(found)["high"]
	refs := []string{"https://www.cve.org/CVERecord?id=CVE-2016-2183", "https://www.cve.org/CVERecord?id=CVE-2016-6329"}
	if high.CWE != 327 || !slices.Equal(high.References, refs) || high.Locations[0].URL != "https://site.example:8443" {
		t.Errorf("high = %+v, want CWE 327, both CVEs and https://site.example:8443", high)
	}
	// A WARN is a problem of the tool's, not of the site.
	if log := logged.String(); !strings.Contains(log, "level=WARN") ||
		!strings.Contains(log, "not tested as proxies do not support proxying it") || !strings.Contains(log, "site.example:8443") {
		t.Fatalf("the WARN entry was not logged at warn with its host: %q", log)
	}
}

// A host egress refused and a port that speaks no TLS each end their run
// early. The job's other hosts keep their findings.
func TestFindingsReportsHostsItCouldNotTest(t *testing.T) {
	warnings(t)
	work := workWith(t, "testtarget_p443.json", "refused_p443.json", "testtarget_p80.json")
	found, err := testssl.New().Findings(t.Context(), testJob("https://testtarget/"), work)
	if len(found) != 51 {
		t.Errorf("%d findings, want the 51 of testtarget:443", len(found))
	}
	if err == nil {
		t.Fatal("Findings reported no error")
	}
	for _, want := range []string{
		"outside.example:443",
		"Can't connect to 'outside.example:443'",
		"testtarget:80",
		"testtarget:80 doesn't seem to be a TLS/SSL enabled server.",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not say %q", err, want)
		}
	}
	if strings.Contains(err.Error(), "testtarget:443") {
		t.Errorf("error %q names testtarget:443, which testssl.sh tested in full", err)
	}
}

// A target the run left no results for, as a run that ends before it reaches
// the host leaves it, was never tested, so Findings names it. A job with no
// https URL has no target to miss.
func TestFindingsNamesTargetsWithoutResults(t *testing.T) {
	warnings(t)
	work := workWith(t, "testtarget_p443.json")
	found, err := testssl.New().Findings(t.Context(), testJob("https://testtarget/", "https://other.example:8443/"), work)
	if len(found) != 51 {
		t.Errorf("%d findings, want the 51 of testtarget:443", len(found))
	}
	if err == nil || !strings.Contains(err.Error(), "other.example:8443") {
		t.Fatalf("error %v, want one naming other.example:8443", err)
	}
	if strings.Contains(err.Error(), "testtarget:443") {
		t.Errorf("error %q names testtarget:443, which testssl.sh tested in full", err)
	}

	if _, err := testssl.New().Findings(t.Context(), testJob("http://testtarget/"), t.TempDir()); err != nil {
		t.Errorf("Findings of a job with no https URL: %v", err)
	}
}

// A run the runner cancels ends on testssl.sh's own marker of a host it did
// not finish. The fixture is such a run, cancelled during the vulnerability
// checks.
func TestFindingsOfACancelledRun(t *testing.T) {
	warnings(t)
	work := workWith(t, "testtarget_p443_cancelled.json")
	found, err := testssl.New().Findings(t.Context(), testJob("https://testtarget/"), work)
	if len(found) != 47 {
		t.Errorf("%d findings, want the 47 the run found before it stopped", len(found))
	}
	want := "testssl.sh stopped testing testtarget:443 early"
	if err == nil || err.Error() != want {
		// The run's NPN and ALPN warnings are not why it stopped.
		t.Fatalf("error %v, want %q", err, want)
	}
}

// A run stopped hard leaves its file cut off. What it holds up to the cut
// still counts.
func TestFindingsKeepsWhatAStoppedRunLeft(t *testing.T) {
	warnings(t)
	b, err := os.ReadFile(filepath.Join("testdata", "testtarget_p443.json"))
	if err != nil {
		t.Fatal(err)
	}
	work := t.TempDir()
	if err := os.WriteFile(filepath.Join(work, "testtarget_p443.json"), b[:len(b)/2], 0o600); err != nil {
		t.Fatal(err)
	}
	found, err := testssl.New().Findings(t.Context(), testJob("https://testtarget/"), work)
	if err == nil {
		t.Fatal("Findings reported no error for a file cut in half")
	}
	if len(found) == 0 || len(found) >= 51 {
		t.Fatalf("%d findings from half the file, want some but not all 51", len(found))
	}
	if _, ok := byRule(found)["TLS1"]; !ok {
		t.Error("the finding of rule TLS1, early in the file, is missing")
	}
}

func TestFindingsRefusesMalformedResults(t *testing.T) {
	for name, e := range map[string]string{
		"unknown severity": entry("x", "SEVERE", "", "", "x"),
		"malformed CWE":    entry("x", "HIGH", "", "CWE-x", "x"),
		"no id":            entry("", "HIGH", "", "", "x"),
		"no port":          `{"id": "x", "ip": "site.example/site.example", "severity": "HIGH", "finding": "x"}`,
	} {
		t.Run(name, func(t *testing.T) {
			work := t.TempDir()
			writeResults(t, work, e)
			if _, err := testssl.New().Findings(t.Context(), testJob("https://site.example:8443/"), work); err == nil {
				t.Fatal("Findings accepted the entry")
			}
		})
	}
}

// The runner reaches Observe through runner.Observer alone, so a signature
// that drifts from it would drop every certificate without a word.
var _ runner.Observer = testssl.Adapter{}

// The test target served one certificate, which testssl.sh fingerprints
// under cert_fingerprintSHA256 in uppercase hex. The fixture's value is the
// SHA-256 of the certificate its cert entry holds.
func TestObserveReadsTheCertificateFingerprint(t *testing.T) {
	work := workWith(t, "testtarget_p443.json")
	got, err := testssl.New().Observe(t.Context(), testJob("https://testtarget/"), work)
	if err != nil {
		t.Fatalf("Observe: %v", err)
	}
	want := job.Observations{Certificates: []job.Certificate{
		{Host: "testtarget", Port: 443, SHA256: "12d6709824da3326b5d40afafc934896f3394c57130cff6eac1117538c2a93f4"},
	}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Observe = %+v, want %+v", got, want)
	}
}

// A host that serves several certificates, as one with an RSA and an ECDSA
// key does, has testssl.sh fingerprint each under cert_fingerprintSHA256
// <hostCert#n>, and each is a certificate it served. The fingerprints of
// their intermediates are not. The fixture is shaped after testssl.sh
// 3.2.5's output for such a host, since the test target serves one.
func TestObserveSeesEveryCertificateOfAHost(t *testing.T) {
	work := workWith(t, "twocerts_p443.json")
	got, err := testssl.New().Observe(t.Context(), testJob("https://site.example/"), work)
	if err != nil {
		t.Fatalf("Observe: %v", err)
	}
	want := job.Observations{Certificates: []job.Certificate{
		{Host: "site.example", Port: 443, SHA256: "ccbf76d20974e563eb51d22ff1171a30472e0ae643b17863befd53614e7fefad"},
		{Host: "site.example", Port: 443, SHA256: "bac57df66fe6368188d1d4521bcffaecee76a03a50ff297a13439f7164de0a5f"},
	}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Observe = %+v, want %+v", got, want)
	}
}

// A job with no https URL leaves testssl.sh nothing to test, so it saw no
// certificate, which is no error.
func TestObserveOfARunWithoutHTTPSIsEmpty(t *testing.T) {
	got, err := testssl.New().Observe(t.Context(), testJob("http://site.example/"), t.TempDir())
	if err != nil || !reflect.DeepEqual(got, job.Observations{}) {
		t.Fatalf("Observe = %+v, %v, want nothing observed", got, err)
	}
}

// Each host's results are a file of their own, and Observe reads every one,
// in the order they are listed.
func TestObserveReadsEveryHostsResults(t *testing.T) {
	work := workWith(t, "testtarget_p443.json", "twocerts_p443.json")
	got, err := testssl.New().Observe(t.Context(), testJob("https://testtarget/", "https://site.example/"), work)
	if err != nil {
		t.Fatalf("Observe: %v", err)
	}
	want := job.Observations{Certificates: []job.Certificate{
		{Host: "testtarget", Port: 443, SHA256: "12d6709824da3326b5d40afafc934896f3394c57130cff6eac1117538c2a93f4"},
		{Host: "site.example", Port: 443, SHA256: "ccbf76d20974e563eb51d22ff1171a30472e0ae643b17863befd53614e7fefad"},
		{Host: "site.example", Port: 443, SHA256: "bac57df66fe6368188d1d4521bcffaecee76a03a50ff297a13439f7164de0a5f"},
	}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Observe = %+v, want %+v", got, want)
	}
}

// A host testssl.sh could not reach served no certificate, which is no error
// of Observe's. Findings reports the host it could not test.
func TestObserveOfAHostItCouldNotReachIsEmpty(t *testing.T) {
	work := workWith(t, "refused_p443.json")
	got, err := testssl.New().Observe(t.Context(), testJob("https://outside.example/"), work)
	if err != nil || !reflect.DeepEqual(got, job.Observations{}) {
		t.Fatalf("Observe = %+v, %v, want nothing observed", got, err)
	}
}

// A run that was stopped closes its file on testssl.sh's own marker, a WARN
// scanTime of "Scan interrupted", which hosts it could not test end on too.
// The certificates it reached before the stop still count, and the job's
// state says it did not complete. The fixture is a run cancelled during the
// vulnerability checks, after the certificate's entries.
func TestObserveOfACancelledRunReportsWhatItReached(t *testing.T) {
	work := workWith(t, "testtarget_p443_cancelled.json")
	got, err := testssl.New().Observe(t.Context(), testJob("https://testtarget/"), work)
	if err != nil {
		t.Fatalf("Observe: %v", err)
	}
	want := job.Observations{Certificates: []job.Certificate{
		{Host: "testtarget", Port: 443, SHA256: "12d6709824da3326b5d40afafc934896f3394c57130cff6eac1117538c2a93f4"},
	}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Observe = %+v, want %+v", got, want)
	}
}

// A certificate list goes on the job's status as Observe returns it, so
// Observe refuses one that holds what it cannot vouch for, a fingerprint
// that is not SHA-256 or a certificate of a host and port the job never
// named, and one read from a results file cut off before its end.
func TestObserveRefusesWhatItCannotTrust(t *testing.T) {
	sum := strings.Repeat("AB", 32)
	for name, c := range map[string]struct {
		url     string
		entries []string
		cut     bool
		says    string
	}{
		"not hex": {
			url: "https://site.example:8443/", entries: []string{entry("cert_fingerprintSHA256", "INFO", "", "", "ZZ"+sum[2:])},
			says: "site.example:8443: entry cert_fingerprintSHA256: encoding/hex: invalid byte",
		},
		"a SHA-1 fingerprint": {
			url: "https://site.example:8443/", entries: []string{entry("cert_fingerprintSHA256", "INFO", "", "", sum[:40])},
			says: "site.example:8443: entry cert_fingerprintSHA256 holds 20 bytes, not a SHA-256 fingerprint",
		},
		"another target": {
			url: "https://site.example/", entries: []string{entry("cert_fingerprintSHA256", "INFO", "", "", sum)},
			says: "entry cert_fingerprintSHA256 is about site.example:8443, which is not one of the job's targets",
		},
		"a cut file": {url: "https://testtarget/", cut: true, says: "testtarget_p443.json ends early"},
	} {
		t.Run(name, func(t *testing.T) {
			work := t.TempDir()
			if c.cut {
				b, err := os.ReadFile(filepath.Join("testdata", "testtarget_p443.json"))
				if err != nil {
					t.Fatal(err)
				}
				// The cut falls after the certificate's entries, which a
				// partial read would report as all the host served.
				if err := os.WriteFile(filepath.Join(work, "testtarget_p443.json"), b[:len(b)*3/4], 0o600); err != nil {
					t.Fatal(err)
				}
			} else {
				writeResults(t, work, c.entries...)
			}
			if got, err := testssl.New().Observe(t.Context(), testJob(c.url), work); err == nil || !strings.Contains(err.Error(), c.says) {
				t.Fatalf("Observe = %+v, %v, want an error saying %q", got, err, c.says)
			}
		})
	}
}
