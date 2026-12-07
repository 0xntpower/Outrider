package egress_test

import (
	"path/filepath"
	"reflect"
	"testing"

	"outrider/internal/egress"
)

func TestScopeAdmits(t *testing.T) {
	base := egress.Scope{ScanID: 7, Hosts: []string{"example.com", "198.51.100.7", "2001:db8::7"}, Ports: []int{80, 443, 8443}}
	oob := base
	oob.AllowOOB = true
	httpsOnly := base
	httpsOnly.HTTPSOnly = true
	only443 := base
	only443.Ports = []int{443}
	noPorts := base
	noPorts.Ports = nil

	cases := []struct {
		name   string
		scope  egress.Scope
		host   string
		port   int
		plain  bool
		reason string
	}{
		{"exact host", base, "example.com", 443, false, ""},
		{"exact host on 80", base, "example.com", 80, true, ""},
		{"host in capitals with a trailing dot", base, "EXAMPLE.Com.", 443, false, ""},
		{"IPv4 literal in scope", base, "198.51.100.7", 443, false, ""},
		{"IPv6 literal in capitals", base, "2001:DB8::7", 443, false, ""},
		{"subdomain", base, "www.example.com", 443, false, egress.ReasonOutOfScope},
		{"in-scope name as a prefix", base, "example.com.evil.net", 443, false, egress.ReasonOutOfScope},
		{"other IPv4 literal", base, "198.51.100.8", 443, false, egress.ReasonOutOfScope},
		{"listed port 80", base, "example.com", 80, false, ""},
		{"listed port 443", base, "example.com", 443, false, ""},
		{"listed port 8443", base, "example.com", 8443, false, ""},
		{"unlisted port", base, "example.com", 8080, false, egress.ReasonPort},
		{"80 not listed", only443, "example.com", 80, false, egress.ReasonPort},
		{"plain HTTP on 80 not listed", only443, "example.com", 80, true, egress.ReasonPort},
		{"443 listed alone", only443, "example.com", 443, false, ""},
		{"no port built in", noPorts, "example.com", 443, false, egress.ReasonPort},
		{"OOB domain without AllowOOB", base, "oast.pro", 443, false, egress.ReasonOutOfScope},
		{"OOB subdomain without AllowOOB", base, "c59e3crp82ke7bcnedq0.oast.fun", 443, false, egress.ReasonOutOfScope},
		{"OOB subdomain", oob, "c59e3crp82ke7bcnedq0.oast.fun", 443, false, ""},
		{"OOB lookalike", oob, "notoast.pro", 443, false, egress.ReasonOutOfScope},
		{"OOB name as a prefix", oob, "oast.pro.evil.net", 443, false, egress.ReasonOutOfScope},
		{"OOB domain on an unlisted port", oob, "oast.pro", 8080, false, egress.ReasonPort},
		{"plain HTTP in an HTTPS-only scope", httpsOnly, "example.com", 80, true, egress.ReasonPlainHTTP},
		{"CONNECT in an HTTPS-only scope", httpsOnly, "example.com", 443, false, ""},
		{"out of scope before plain HTTP", httpsOnly, "www.example.com", 80, true, egress.ReasonOutOfScope},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ok, reason := c.scope.Admits(c.host, c.port, c.plain)
			if ok != (c.reason == "") || reason != c.reason {
				t.Fatalf("Admits(%q, %d, %v) = %v, %q, want reason %q", c.host, c.port, c.plain, ok, reason, c.reason)
			}
		})
	}
	for _, d := range egress.OOBDomains {
		if ok, reason := oob.Admits(d, 443, false); !ok {
			t.Errorf("Admits(%q) with AllowOOB = false, %q", d, reason)
		}
		if ok, reason := base.Admits(d, 443, false); ok || reason != egress.ReasonOutOfScope {
			t.Errorf("Admits(%q) without AllowOOB = %v, %q", d, ok, reason)
		}
	}
}

func TestScopeFileRoundTripAndAbsence(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "scope.json")
	want := egress.Scope{ScanID: 7, Hosts: []string{"example.com"}, Ports: []int{8443}, AllowOOB: true, HTTPSOnly: true, Isolation: "6f1d0c3a9be24e57"}

	if _, ok, err := egress.ReadScope(path); err != nil || ok {
		t.Fatalf("ReadScope before a write = ok %v, %v", ok, err)
	}
	if err := egress.WriteScope(path, want); err != nil {
		t.Fatalf("WriteScope: %v", err)
	}
	assertEntries(t, dir, "scope.json")
	got, ok, err := egress.ReadScope(path)
	if err != nil || !ok || !reflect.DeepEqual(got, want) {
		t.Fatalf("ReadScope = %+v, ok %v, %v, want %+v", got, ok, err, want)
	}

	for range 2 {
		if err := egress.ClearScope(path); err != nil {
			t.Fatalf("ClearScope: %v", err)
		}
	}
	if _, ok, err := egress.ReadScope(path); err != nil || ok {
		t.Fatalf("ReadScope after ClearScope = ok %v, %v", ok, err)
	}
	assertEntries(t, dir)
}
