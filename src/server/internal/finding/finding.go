// Package finding is the one shape every scanner's results take: the
// normalized finding, its fingerprint, the collapse of one rule's hits into
// one finding, and the comparison of a scan with its baseline. Store keeps
// each scan's findings and each site's dismissals in the findings and
// dismissals tables, and Routes serves the dismissals under
// /api/v1/sites/{id}/dismissals.
//
// Store states its own contract. The other types are plain values with no
// synchronization. Every function reads its arguments without modifying
// them, so concurrent calls are safe as long as no caller mutates the same
// arguments meanwhile.
package finding

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// Severity ranks a finding. Each scanner adapter maps its tool's own scale
// onto it. The zero value means unset and is not a severity, so it neither
// marshals nor parses. Higher values are more severe.
type Severity int

// The severities, least severe first.
const (
	Info Severity = iota + 1
	Low
	Medium
	High
	Critical
)

var severityNames = [...]string{
	Info:     "info",
	Low:      "low",
	Medium:   "medium",
	High:     "high",
	Critical: "critical",
}

// ParseSeverity reads the text form, one of "info", "low", "medium", "high"
// or "critical", in lowercase only. Anything else is an error.
func ParseSeverity(s string) (Severity, error) {
	for sev := Info; sev <= Critical; sev++ {
		if severityNames[sev] == s {
			return sev, nil
		}
	}
	return 0, fmt.Errorf("unknown severity %q", s)
}

func (s Severity) valid() bool {
	return s >= Info && s <= Critical
}

// String returns the text form, or Severity(n) for a value that is not a
// severity.
func (s Severity) String() string {
	if !s.valid() {
		return "Severity(" + strconv.Itoa(int(s)) + ")"
	}
	return severityNames[s]
}

// MarshalText returns the text form. It fails on a value that is not a
// severity, the unset zero included, so a finding never stores one.
func (s Severity) MarshalText() ([]byte, error) {
	if !s.valid() {
		return nil, fmt.Errorf("marshal %v: not a severity", s)
	}
	return []byte(severityNames[s]), nil
}

// UnmarshalText parses the text form as ParseSeverity does, and leaves s
// unchanged on an error.
func (s *Severity) UnmarshalText(b []byte) error {
	sev, err := ParseSeverity(string(b))
	if err != nil {
		return err
	}
	*s = sev
	return nil
}

// Location is one place a finding was seen. URL, Method and Param identify
// it, and Evidence is what the scanner saw there.
type Location struct {
	URL      string `json:"url"`
	Method   string `json:"method,omitempty"`
	Param    string `json:"param,omitempty"`
	Evidence string `json:"evidence,omitempty"`
}

// Finding is one scanner rule firing on one host. Its identity is its
// Fingerprint. Locations lists at most MaxLocations of the places it was seen,
// and LocationCount counts all of them. Partial means the scanner run that
// produced it was cancelled or timed out, so the finding may be incomplete.
type Finding struct {
	Scanner       string     `json:"scanner"`
	RuleID        string     `json:"rule_id"`
	Host          string     `json:"host"`
	Title         string     `json:"title"`
	Severity      Severity   `json:"severity"`
	Confidence    string     `json:"confidence,omitempty"`
	CWE           int        `json:"cwe,omitempty"`
	Description   string     `json:"description,omitempty"`
	Solution      string     `json:"solution,omitempty"`
	References    []string   `json:"references,omitempty"`
	Locations     []Location `json:"locations"`
	LocationCount int        `json:"location_count"`
	Partial       bool       `json:"partial,omitempty"`
}

// MaxLocations caps how many locations a collapsed finding lists.
const MaxLocations = 100

// Fingerprint identifies the finding across scans: the hex SHA-256 of the
// scanner, the rule id and the normalized host, NUL-separated so no two
// different triples hash the same bytes. Nothing else changes it.
func (f Finding) Fingerprint() string {
	sum := sha256.Sum256([]byte(f.Scanner + "\x00" + f.RuleID + "\x00" + NormalizeHost(f.Host)))
	return hex.EncodeToString(sum[:])
}

// NormalizeHost lowercases a host name and removes its trailing dot, so the
// spellings of one DNS name compare equal.
func NormalizeHost(h string) string {
	return strings.TrimSuffix(strings.ToLower(h), ".")
}

// Collapse merges the findings that share a fingerprint into one. The merged
// finding takes the text of its first most severe input, the normalized host,
// every distinct location (by URL, method and param, listing the first
// MaxLocations seen), and is partial if any input was. The result is sorted
// by severity descending, then title, then host. in is not modified.
//
// An input that already counts more locations than it lists, as a collapsed
// finding can, adds the unlisted ones to the count, so collapsing twice
// changes nothing. When two such inputs merge, their unlisted locations may
// overlap and the count is then an upper bound.
func Collapse(in []Finding) []Finding {
	groups := make(map[string]*merged, len(in))
	for i := range in {
		f := &in[i]
		fp := f.Fingerprint()
		g, ok := groups[fp]
		if !ok {
			g = &merged{
				head: *f,
				// Non-nil, so a finding without locations encodes them as [].
				locations: make([]Location, 0, min(len(f.Locations), MaxLocations)),
				seen:      make(map[locationKey]bool),
			}
			groups[fp] = g
		}
		g.add(f)
	}

	out := make([]Finding, 0, len(groups))
	for _, g := range groups {
		out = append(out, g.finding())
	}
	slices.SortFunc(out, sortOrder)
	return out
}

// sortOrder orders findings by severity descending, then title, then host.
// Scanner and rule id last make the order total over findings with distinct
// fingerprints, such as Collapse's output or one scan's stored findings,
// since no two of them share all of severity, title, normalized host,
// scanner and rule id.
func sortOrder(a, b Finding) int {
	return cmp.Or(
		cmp.Compare(b.Severity, a.Severity),
		cmp.Compare(a.Title, b.Title),
		cmp.Compare(a.Host, b.Host),
		cmp.Compare(a.Scanner, b.Scanner),
		cmp.Compare(a.RuleID, b.RuleID),
	)
}

type locationKey struct {
	url, method, param string
}

// merged accumulates the findings of one fingerprint.
type merged struct {
	head      Finding
	locations []Location
	seen      map[locationKey]bool
	count     int
	partial   bool
}

func (m *merged) add(f *Finding) {
	if f.Severity > m.head.Severity {
		m.head = *f
	}
	m.partial = m.partial || f.Partial
	for _, l := range f.Locations {
		k := locationKey{url: l.URL, method: l.Method, param: l.Param}
		if m.seen[k] {
			continue
		}
		m.seen[k] = true
		m.count++
		if len(m.locations) < MaxLocations {
			m.locations = append(m.locations, l)
		}
	}
	if unlisted := f.LocationCount - len(f.Locations); unlisted > 0 {
		m.count += unlisted
	}
}

func (m *merged) finding() Finding {
	f := m.head
	f.Host = NormalizeHost(f.Host)
	f.Locations = m.locations
	f.LocationCount = m.count
	f.Partial = m.partial
	return f
}
