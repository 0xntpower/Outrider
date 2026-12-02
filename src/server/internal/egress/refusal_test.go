package egress_test

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"outrider/internal/egress"
)

func refusalAt(scanID int64, host, reason string, minute int) egress.Refusal {
	return egress.Refusal{
		ScanID: scanID,
		Host:   host,
		Port:   443,
		Reason: reason,
		Time:   time.Date(2026, 12, 2, 16, minute, 0, 0, time.UTC),
	}
}

func TestRefusalsAppendReadPrune(t *testing.T) {
	dir := t.TempDir()
	cdn := refusalAt(7, "cdn.example.net", egress.ReasonOutOfScope, 1)
	other := refusalAt(8, "fonts.example.org", egress.ReasonOutOfScope, 2)
	private := refusalAt(7, "intranet.example.com", egress.ReasonPrivate, 3)
	for _, r := range []egress.Refusal{cdn, other, private} {
		if err := egress.AppendRefusal(dir, r); err != nil {
			t.Fatalf("AppendRefusal: %v", err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("not a scan's file"), 0o600); err != nil {
		t.Fatal(err)
	}
	assertEntries(t, dir, "7.jsonl", "8.jsonl", "notes.txt")

	raw, err := os.ReadFile(filepath.Join(dir, "7.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if n := bytes.Count(raw, []byte("\n")); n != 2 {
		t.Fatalf("7.jsonl holds %d lines, want one per refusal:\n%s", n, raw)
	}
	assertRefusals(t, dir, 7, cdn, private)
	assertRefusals(t, dir, 8, other)
	assertRefusals(t, dir, 9)

	if err := egress.PruneRefusals(dir, 8); err != nil {
		t.Fatalf("PruneRefusals: %v", err)
	}
	assertEntries(t, dir, "8.jsonl", "notes.txt")
	assertRefusals(t, dir, 8, other)
	assertRefusals(t, dir, 7)
}

// A refusal is one write of a whole line, so a line without its newline is
// one the reader caught mid-write. A whole line that does not decode is an
// error.
func TestReadRefusalsLines(t *testing.T) {
	dir := t.TempDir()
	cdn := refusalAt(7, "cdn.example.net", egress.ReasonOutOfScope, 1)
	if err := egress.AppendRefusal(dir, cdn); err != nil {
		t.Fatalf("AppendRefusal: %v", err)
	}
	appendRaw(t, filepath.Join(dir, "7.jsonl"), `{"scan_id":7,"host":"cdn.exa`)
	assertRefusals(t, dir, 7, cdn)

	appendRaw(t, filepath.Join(dir, "7.jsonl"), "\n")
	_, err := egress.ReadRefusals(dir, 7)
	if err == nil || !strings.Contains(err.Error(), "7.jsonl") {
		t.Fatalf("ReadRefusals of a broken line = %v, want an error naming 7.jsonl", err)
	}
}

func assertRefusals(t *testing.T, dir string, scanID int64, want ...egress.Refusal) {
	t.Helper()
	got, err := egress.ReadRefusals(dir, scanID)
	if err != nil {
		t.Fatalf("ReadRefusals(%d): %v", scanID, err)
	}
	if len(got) != len(want) || (len(want) > 0 && !reflect.DeepEqual(got, want)) {
		t.Fatalf("ReadRefusals(%d) = %+v\nwant %+v", scanID, got, want)
	}
}

func appendRaw(t *testing.T, path, s string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(s); err != nil {
		t.Fatal(err)
	}
}
