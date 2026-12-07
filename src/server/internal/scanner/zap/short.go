package zap

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// short reports why the plan ZAP ran in work covered less than it was to, or
// nil: its passive scan wait ended with records left to scan, as the plan's
// script wrote them, or its active scan, which the plan runs at Attack,
// ended at its maxScanDurationInMins or was stopped before it ended, as ZAP's
// log shows.
func short(work string) error {
	limit, err := activeLimit(work)
	if err != nil {
		return err
	}
	cuts := []error{passiveCut(work)}
	if limit > 0 {
		cuts = append(cuts, activeCut(work, limit))
	}
	return errors.Join(cuts...)
}

// activeLimit returns the maxScanDurationInMins of the active scan of the
// plan in work, or 0 for a plan with none.
func activeLimit(work string) (int, error) {
	b, err := os.ReadFile(filepath.Join(work, planFile))
	if err != nil {
		return 0, fmt.Errorf("read the plan: %w", err)
	}
	var p plan
	if err := json.Unmarshal(b, &p); err != nil {
		return 0, fmt.Errorf("read the plan: %w", err)
	}
	for _, pj := range p.Jobs {
		if pj.Type == "activeScan" && pj.Parameters != nil {
			return pj.Parameters.MaxScanDurationInMins, nil
		}
	}
	return 0, nil
}

// passiveCut reports a passive scan wait that ended with records left to
// scan, as the plan's script wrote them to passiveLeftFile, or a plan that
// ended before the script ran.
func passiveCut(work string) error {
	b, err := os.ReadFile(filepath.Join(work, passiveLeftFile))
	if errors.Is(err, fs.ErrNotExist) {
		return errors.New("the plan ended before its passive scan did")
	}
	if err != nil {
		return fmt.Errorf("read what the passive scan left: %w", err)
	}
	left, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil {
		return fmt.Errorf("read what the passive scan left: %w", err)
	}
	if left > 0 {
		return fmt.Errorf("its passive scan ran out of time with %d records left to scan", left)
	}
	return nil
}

// activeCut reports an active scan, whose limit is limit minutes, that ZAP's
// log in work shows ended at that limit, was stopped, stopped a rule it was
// running, or never ended.
func activeCut(work string, limit int) error {
	var (
		ended, stopped, ruleCut bool
		longest                 float64
	)
	for roll := zapLogRolls; roll >= 0; roll-- {
		name := zapLog
		if roll > 0 {
			name += "." + strconv.Itoa(roll)
		}
		err := readLog(filepath.Join(work, homeDir, name), func(line string) {
			ended = ended || scanEnded.MatchString(line)
			stopped = stopped || scanStopped.MatchString(line)
			ruleCut = ruleCut || ruleStopped.MatchString(line)
			if m := hostEnded.FindStringSubmatch(line); m != nil {
				if s, err := strconv.ParseFloat(strings.Replace(m[1], ",", ".", 1), 64); err == nil {
					longest = max(longest, s)
				}
			}
		})
		if err != nil {
			return err
		}
	}
	switch {
	case longest >= float64(limit)*time.Minute.Seconds():
		return fmt.Errorf("its active scan reached its %d-minute limit before it ended", limit)
	case stopped:
		return errors.New("its active scan was stopped before it ended")
	case ruleCut:
		return errors.New("its active scan stopped a rule before the rule ended")
	case !ended:
		return errors.New("its active scan did not run to its end")
	}
	return nil
}

// readLog calls line with each line of ZAP's log at path. A rolled log that
// is not there was never written.
func readLog(path string, line func(string)) error {
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("open ZAP's log: %w", err)
	}
	defer f.Close()
	lines := bufio.NewScanner(f)
	lines.Buffer(nil, maxLogLine)
	for lines.Scan() {
		line(lines.Text())
	}
	if err := lines.Err(); err != nil {
		return fmt.Errorf("read ZAP's log %s: %w", filepath.Base(path), err)
	}
	return nil
}
