package scan

import (
	"time"

	"outrider/internal/scanner/job"
)

// Limits is how long one scanner's job may run, and how hard it may drive
// the site, at one level.
type Limits struct {
	// Deadline is the time the job may take for one start URL. The worker
	// multiplies it by the scan's number of start URLs, 1 to 20, since a
	// scanner's work grows with them: nuclei runs every template against
	// each.
	Deadline time.Duration
	// Rate bounds the job's requests to the site.
	Rate job.Rate
}

// LimitsFor returns the limits of the scanner's jobs at level, the scanner
// named as its adapter's Name. A scanner or level the table does not name
// gets the zero Limits: no time and no rate.
func LimitsFor(scanner string, level job.Level) Limits {
	return limits[limitKey{scanner: scanner, level: level}]
}

// limitKey names one row of the table.
type limitKey struct {
	scanner string
	level   job.Level
}

// gentle is the rate of every job: 20 requests a second, 4 at a time. The
// contract tests ran each scanner at it until they moved to the test rate,
// and the times below were measured at it. It is under a seventh of
// nuclei's own default of 150 a second. ZAP, nuclei and feroxbuster run side
// by side, so a site sees about 60 a second from the three, which a small
// production site carries. 20 divides 1000, so ZAP's limiter, which spaces
// requests in whole milliseconds, keeps to it exactly. Any rate stays at most
// 1000 a second, since ZAP reads more as no limit at all.
var gentle = job.Rate{RequestsPerSecond: 20, Concurrency: 4}

// limits is the table LimitsFor reads, with the reason for each number.
var limits = map[limitKey]Limits{
	// ZAP stops each job of its plan at its share of the deadline, so for ZAP
	// the deadline is how long it may crawl and attack a large site, not a
	// margin over a run of known length: the 6-page test site took 19 s at
	// Safe and 106 s at Attack. ZAP refuses a deadline under 4 minutes at Safe
	// and 6 at Attack. 30 minutes leave the Safe plan 21 for the spider and 7
	// for the passive scan, about 25,000 requests at 20 a second.
	{scanner: "zap", level: job.Safe}: {Deadline: 30 * time.Minute, Rate: gentle},
	// Two hours leave the Attack plan 14 minutes each for the spider, the
	// Client Spider and the passive scan, and 76 for the active scan, which
	// sends dozens of payloads per parameter and is the part that grows with
	// a real site. Its browsers took the test site's Attack run from 41 s to
	// 63 s with the DOM XSS rule's Firefox, and to 106 s with the Client
	// Spider's too.
	{scanner: "zap", level: job.Attack}: {Deadline: 2 * time.Hour, Rate: gentle},
	// A Safe job runs nuclei alone, which sends about 18,300 requests per
	// start URL, about 15 minutes at 20 a second (13 measured on the test
	// target). 45 minutes is about three times that, so a site slow enough to
	// hold 4 requests in flight to 8 a second, half a second an answer, still
	// finishes, in 38.
	{scanner: "nuclei", level: job.Safe}: {Deadline: 45 * time.Minute, Rate: gentle},
	// An Attack job runs four steps, each on its share of the time left.
	// katana crawls on up to a fifth of the time (57 s on the test target,
	// its whole share when it stalls after a form post). The key check, on a
	// tenth of what is left, sends about 34 requests a crawled URL, up to
	// 100 URLs, 3 minutes at 20 a second (204 for the test target's 6). The
	// fuzzing, on a quarter of what is left then, sends about 150 a crawled
	// URL with one parameter, up to 100 URLs (154 for each of the test
	// target's 2). nuclei's own run goes last, to the deadline, and sends
	// about 20,700 requests, about 17 minutes at 20 a second (14 measured)
	// and 43 at 8. 90 minutes leave the fuzzing at least 16, about 19,000
	// requests at 20 a second, which covers 100 URLs of one parameter (about
	// 15,000), and nuclei's run at least 48, what a crawl, a key check and a
	// fuzzing that use their whole shares leave, so a site at 8 a second
	// still finishes it. When the crawl found nothing to fuzz, nuclei's run
	// gets the fuzzing's time too. A step after the crawl that runs out of
	// its share times the job out with its findings partial. feroxbuster's
	// Attack job runs up to four hours, so this one makes no scan longer.
	{scanner: "nuclei", level: job.Attack}: {Deadline: 90 * time.Minute, Rate: gentle},
	// testssl.sh runs the same checks at both levels, about 105 s for one
	// host on the test target, and tests a job's hosts and ports one after
	// another, so a start URL adds at most one such run. Ten minutes is five
	// times that. It takes no rate and sends few requests, so gentle only
	// keeps its job's rate positive.
	{scanner: "testssl", level: job.Safe}:   {Deadline: 10 * time.Minute, Rate: gentle},
	{scanner: "testssl", level: job.Attack}: {Deadline: 10 * time.Minute, Rate: gentle},
	// At Safe feroxbuster requests each of common.txt's 4,751 words in the
	// start URL's directory and goes no deeper, about 4 minutes at 20 a
	// second: a run in the contract's test stack sent the test target 4,760
	// requests in 245 s. 20 minutes is five times that, so a site that
	// answers 8 a second still finishes, in 10. It scans a job's start URLs
	// one after another.
	{scanner: "feroxbuster", level: job.Safe}: {Deadline: 20 * time.Minute, Rate: gentle},
	// At Attack it requests raft-small-words.txt's 43,007 words with
	// common.txt's, 43,897 once each, about 37 minutes at 20 a second, and
	// then again in each directory it finds there (depth 2). A run in the
	// contract's test stack scanned four directories of the test target,
	// 175,621 requests in 356 s at 500 a second, which take 2 hours 26
	// minutes at 20. Four hours cover those four with 94 minutes to spare,
	// and up to six directories at 20 a second, or two at 8 (91 minutes
	// each). A site with more ends timed out with the paths found so far,
	// since the recursion's time grows with every directory it finds. A scan
	// lasts as long as its longest job, so at Attack, which the owner opts
	// into, feroxbuster can run up to two hours past ZAP's deadline.
	{scanner: "feroxbuster", level: job.Attack}: {Deadline: 4 * time.Hour, Rate: gentle},
}
