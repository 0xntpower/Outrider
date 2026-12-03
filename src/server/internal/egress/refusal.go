package egress

import (
	"bytes"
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

// maxRefusalLogSize caps a read of one scan's refusal log.
const maxRefusalLogSize = 16 << 20

// maxRefusals caps the records one read returns. While it runs, Proxy logs
// each host, port and reason at most once per scan and stops logging a scan at
// this many, so its log stays within the cap. Without the cap, a log egress
// filled with tiny lines that decode would cost the server millions of
// records.
const maxRefusals = 10000

// refusalLogExt ends the name of every scan's refusal log.
const refusalLogExt = ".jsonl"

// Refusal is one connection egress refused during a scan.
type Refusal struct {
	ScanID int64     `json:"scan_id"`
	Host   string    `json:"host"`
	Port   int       `json:"port"`
	Reason string    `json:"reason"`
	Time   time.Time `json:"time"`
}

// refusalLog names the refusal log of a scan.
func refusalLog(scanID int64) string {
	return strconv.FormatInt(scanID, 10) + refusalLogExt
}

// AppendRefusal adds r to its scan's refusal log, <dir>/<scan id>.jsonl, as
// one JSON line. Egress is the only writer. Concurrent calls are safe: on
// Linux each line is one write to a file opened for appending, so lines do
// not interleave.
func AppendRefusal(dir string, r Refusal) error {
	line, err := json.Marshal(r)
	if err != nil {
		return fmt.Errorf("encode refusal: %w", err)
	}
	line = append(line, '\n')
	name := refusalLog(r.ScanID)
	err = inDir(dir, func(root *os.Root) error {
		f, err := openRegular(root, name, os.O_WRONLY|os.O_CREATE|os.O_APPEND)
		if err != nil {
			return err
		}
		_, werr := f.Write(line)
		return errors.Join(werr, f.Close())
	})
	if err != nil {
		return fmt.Errorf("append to refusal log %s: %w", filepath.Join(dir, name), err)
	}
	return nil
}

// ReadRefusals reads the refusals of one scan in the order egress logged
// them. A missing log is an empty list. A log over 16 MiB, or with more than
// 10000 refusals, is an error.
//
// The last line may still lack its newline while egress writes it. It is left
// for the next read, since a line is whole only once its newline is there.
func ReadRefusals(dir string, scanID int64) ([]Refusal, error) {
	name := refusalLog(scanID)
	path := filepath.Join(dir, name)
	var b []byte
	err := inDir(dir, func(r *os.Root) (err error) {
		b, _, err = readCapped(r, name, maxRefusalLogSize)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("read refusal log %s: %w", path, err)
	}
	// Egress writes the file, so its line count sizes nothing past the cap.
	out := make([]Refusal, 0, min(bytes.Count(b, []byte("\n")), maxRefusals))
	n := 0
	for line := range bytes.Lines(b) {
		n++
		if !bytes.HasSuffix(line, []byte("\n")) {
			break
		}
		if len(out) == maxRefusals {
			return nil, fmt.Errorf("refusal log %s holds more than %d refusals", path, maxRefusals)
		}
		var r Refusal
		if err := json.Unmarshal(line, &r); err != nil {
			return nil, fmt.Errorf("decode refusal log %s line %d: %w", path, n, err)
		}
		out = append(out, r)
	}
	return out, nil
}

// PruneRefusals removes the refusal log of every scan but keep. Files in dir
// that are not a scan's refusal log stay.
func PruneRefusals(dir string, keep int64) error {
	kept := refusalLog(keep)
	err := inDir(dir, func(r *os.Root) error {
		entries, err := fs.ReadDir(r.FS(), ".")
		if err != nil {
			return err
		}
		for _, e := range entries {
			if e.Name() == kept || !strings.HasSuffix(e.Name(), refusalLogExt) {
				continue
			}
			if err := r.Remove(e.Name()); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("prune refusal logs in %s: %w", dir, err)
	}
	return nil
}
