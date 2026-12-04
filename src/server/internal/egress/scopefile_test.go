package egress_test

import (
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"outrider/internal/egress"
)

func TestScopeFilePublishesClearsAndReadsRefusals(t *testing.T) {
	dir, logDir := t.TempDir(), t.TempDir()
	f := egress.ScopeFile{Path: filepath.Join(dir, "scope.json"), LogDir: logDir}
	want := egress.Scope{ScanID: 7, Hosts: []string{"shop.example"}, Ports: []int{443, 8443}, HTTPSOnly: true}

	if err := f.Publish(want); err != nil {
		t.Fatalf("Publish: %v", err)
	}
	got, ok, err := egress.ReadScope(f.Path)
	if err != nil || !ok || !reflect.DeepEqual(got, want) {
		t.Fatalf("ReadScope after Publish = %+v, ok %v, %v, want %+v", got, ok, err, want)
	}

	at := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	mine := egress.Refusal{ScanID: 7, Host: "cdn.example", Port: 443, Reason: egress.ReasonOutOfScope, Time: at}
	other := egress.Refusal{ScanID: 8, Host: "other.example", Port: 443, Reason: egress.ReasonOutOfScope, Time: at}
	for _, r := range []egress.Refusal{mine, other} {
		if err := egress.AppendRefusal(logDir, r); err != nil {
			t.Fatalf("AppendRefusal: %v", err)
		}
	}
	refused, err := f.Refusals(7)
	if err != nil || !reflect.DeepEqual(refused, []egress.Refusal{mine}) {
		t.Fatalf("Refusals(7) = %+v, %v, want only scan 7's", refused, err)
	}
	if refused, err := f.Refusals(9); err != nil || len(refused) != 0 {
		t.Fatalf("Refusals of a scan egress logged nothing for = %+v, %v, want none", refused, err)
	}

	for range 2 {
		if err := f.Clear(); err != nil {
			t.Fatalf("Clear: %v", err)
		}
	}
	if _, ok, err := egress.ReadScope(f.Path); err != nil || ok {
		t.Fatalf("ReadScope after Clear = ok %v, %v, want no scope", ok, err)
	}
}
