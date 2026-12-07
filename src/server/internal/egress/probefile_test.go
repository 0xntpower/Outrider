package egress_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"testing/synctest"
	"time"

	"outrider/internal/egress"
)

func TestProbeFileWaitsForTheResult(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dir, logDir := t.TempDir(), t.TempDir()
		f := egress.ProbeFile{Dir: dir, LogDir: logDir, Poll: time.Second}
		type outcome struct {
			results []egress.ProbeResult
			err     error
		}
		done := make(chan outcome, 1)
		go func() {
			results, err := f.Probe(t.Context(), 7, egress.ProbeEnd, []string{"https://site.example/"})
			done <- outcome{results, err}
		}()

		synctest.Wait()
		b, err := os.ReadFile(filepath.Join(dir, egress.ProbeFileName))
		if err != nil {
			t.Fatalf("the probe request: %v", err)
		}
		var req egress.ProbeRequest
		if err := json.Unmarshal(b, &req); err != nil {
			t.Fatal(err)
		}
		if want := (egress.ProbeRequest{ScanID: 7, Round: egress.ProbeEnd, URLs: []string{"https://site.example/"}}); !reflect.DeepEqual(req, want) {
			t.Fatalf("probe request = %+v, want %+v", req, want)
		}
		time.Sleep(time.Minute)
		synctest.Wait()
		select {
		case o := <-done:
			t.Fatalf("Probe returned %+v, %v before egress wrote a result", o.results, o.err)
		default:
		}

		want := []egress.ProbeResult{{URL: "https://site.example/", Blocked: true, Status: 403, Reason: "cloudflare challenge"}}
		b, err = json.Marshal(want)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(logDir, egress.ProbeResultName(7, egress.ProbeEnd)), b, 0o600); err != nil {
			t.Fatal(err)
		}
		o := <-done
		if o.err != nil || !reflect.DeepEqual(o.results, want) {
			t.Fatalf("Probe = %+v, %v, want %+v", o.results, o.err, want)
		}
	})
}

func TestProbeFileGivesUpWhenCtxEnds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := egress.ProbeFile{Dir: t.TempDir(), LogDir: t.TempDir(), Poll: time.Second}
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
		defer cancel()
		results, err := f.Probe(ctx, 7, egress.ProbeStart, []string{"https://site.example/"})
		if !errors.Is(err, context.DeadlineExceeded) || results != nil {
			t.Fatalf("Probe = %+v, %v, want no results and the deadline", results, err)
		}
	})
}
