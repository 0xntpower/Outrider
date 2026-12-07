package egress

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// ProbeFile is the server's side of the probes: it writes a probe request
// beside the scope file egress reads, and reads its results from egress's log
// directory, as ScopeFile does the scope and the refusals. It writes the
// request through one fixed temporary name, so it takes one caller at a time,
// the scan worker.
type ProbeFile struct {
	Dir    string        // the Tor scope file's directory, or the direct one's
	LogDir string        // the log directory of that scope's egress
	Poll   time.Duration // 1 s
}

// Probe writes the request and waits, until ctx ends, for its results.
func (f ProbeFile) Probe(ctx context.Context, scanID int64, round ProbeRound, urls []string) ([]ProbeResult, error) {
	b, err := json.Marshal(ProbeRequest{ScanID: scanID, Round: round, URLs: urls})
	if err != nil {
		return nil, fmt.Errorf("encode probe request: %w", err)
	}
	if err := inDir(f.Dir, func(r *os.Root) error { return writeFile(r, ProbeFileName, b) }); err != nil {
		return nil, fmt.Errorf("write probe request %s: %w", filepath.Join(f.Dir, ProbeFileName), err)
	}
	name := ProbeResultName(scanID, round)
	tick := time.NewTicker(f.Poll)
	defer tick.Stop()
	for {
		results, ok, err := readProbeResults(f.LogDir, name)
		if err != nil {
			return nil, err
		}
		if ok {
			return results, nil
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("wait for the %s probe of scan %d: %w", round, scanID, ctx.Err())
		case <-tick.C:
		}
	}
}

// readProbeResults reads the probe result file name in dir. ok is false while
// there is none.
func readProbeResults(dir, name string) (results []ProbeResult, ok bool, err error) {
	path := filepath.Join(dir, name)
	var b []byte
	err = inDir(dir, func(r *os.Root) (err error) {
		b, ok, err = readCapped(r, name, maxProbeFileSize)
		return err
	})
	if err != nil {
		return nil, false, fmt.Errorf("read probe results %s: %w", path, err)
	}
	if !ok {
		return nil, false, nil
	}
	if err := json.Unmarshal(b, &results); err != nil {
		return nil, false, fmt.Errorf("decode probe results %s: %w", path, err)
	}
	return results, true, nil
}
