package finding

// Baseline is the earlier scan a scan is compared with: its collapsed
// findings, and for each scanner whether its run completed. A scanner missing
// from Completed counts as not completed.
type Baseline struct {
	Findings  []Finding
	Completed map[string]bool // scanner name to whether its run completed
}

// Comparison says what changed since the baseline. New and Unknown hold
// fingerprints of current findings. A fingerprint is in Unknown, and never in
// New, when its scanner did not complete in one of the two scans, because a
// run that stopped early cannot tell what it missed. For the same reason
// Fixed holds only findings whose scanner completed in both.
type Comparison struct {
	HasBaseline bool
	New         map[string]bool // fingerprints new since the baseline
	Unknown     map[string]bool // fingerprints whose scanner did not complete in one of the two scans
	Fixed       []Finding       // in the baseline, absent now, scanner completed in both
}

// Compare compares the current scan's collapsed findings with base.
// completedNow maps each scanner of the current scan to whether its run
// completed, and a missing scanner counts as not completed. A nil base means
// there is no earlier scan to compare with, and the result says only that.
// Fixed keeps the baseline's order.
func Compare(current []Finding, completedNow map[string]bool, base *Baseline) Comparison {
	if base == nil {
		return Comparison{}
	}
	bothCompleted := func(scanner string) bool {
		return completedNow[scanner] && base.Completed[scanner]
	}

	before := make(map[string]bool, len(base.Findings))
	for i := range base.Findings {
		before[base.Findings[i].Fingerprint()] = true
	}

	c := Comparison{HasBaseline: true, New: map[string]bool{}, Unknown: map[string]bool{}}
	now := make(map[string]bool, len(current))
	for i := range current {
		f := &current[i]
		fp := f.Fingerprint()
		now[fp] = true
		switch {
		case !bothCompleted(f.Scanner):
			c.Unknown[fp] = true
		case !before[fp]:
			c.New[fp] = true
		}
	}

	for i := range base.Findings {
		f := &base.Findings[i]
		if bothCompleted(f.Scanner) && !now[f.Fingerprint()] {
			c.Fixed = append(c.Fixed, *f)
		}
	}
	return c
}
