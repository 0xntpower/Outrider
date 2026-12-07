package scan

import (
	"time"

	"outrider/internal/scanner/job"
)

// Limits is how long one scanner's job may run, and how hard it may drive
// the site, at one level on one route.
type Limits struct {
	// Deadline is the time the job may take: for one start URL when
	// PerStartURL is set, and for the whole job otherwise (JobDeadline).
	Deadline time.Duration
	// Rate bounds the job's requests to the site.
	Rate job.Rate
	// PerStartURL multiplies Deadline by the scan's number of start URLs, 1
	// to 20, for a scanner whose work grows with them: nuclei runs every
	// template against each.
	PerStartURL bool
}

// JobDeadline is the time a job of a scan with startURLs start URLs may take.
func (l Limits) JobDeadline(startURLs int) time.Duration {
	if !l.PerStartURL {
		return l.Deadline
	}
	return l.Deadline * time.Duration(startURLs)
}

// LimitsFor returns the limits of the scanner's jobs at level on route, the
// scanner named as its adapter's Name. A scanner, level or route the table
// does not name gets the zero Limits: no time and no rate.
func LimitsFor(scanner string, level job.Level, route Route) Limits {
	return limits[limitKey{scanner: scanner, level: level, route: route}]
}

// limitKey names one row of the table.
type limitKey struct {
	scanner string
	level   job.Level
	route   Route
}

// gentle is the rate of every direct job: 20 requests a second, 4 at a
// time. The contract tests ran each scanner at it until they moved to the
// test rate, and the times below were measured at it. It is under a seventh
// of nuclei's own default of 150 a second. ZAP, nuclei and feroxbuster run side
// by side, so a site sees about 60 a second from the three, which a small
// production site carries. 20 divides 1000, so ZAP's limiter, which spaces
// requests in whole milliseconds, keeps to it exactly. Any rate stays at most
// 1000 a second, since ZAP reads more as no limit at all.
var gentle = job.Rate{RequestsPerSecond: 20, Concurrency: 4}

// torRate is the rate of every job through Tor: 5 requests a second, 4 at a
// time. A Tor exit is a volunteer's relay, whose operator takes the abuse
// complaints a scan draws, and exit operators complain of scanning through
// them, so a Tor scan goes at a quarter of gentle. Three scanners side by
// side send a site about 15 a second.
var torRate = job.Rate{RequestsPerSecond: 5, Concurrency: 4}

// limits is the table LimitsFor reads, with the reason for each number.
var limits = map[limitKey]Limits{
	// ZAP stops each job of its plan at its share of the deadline, so for ZAP
	// the deadline is how long it may crawl and attack a large site, not a
	// margin over a run of known length: the 6-page test site took 19 s at
	// Safe and 106 s at Attack. ZAP refuses a deadline under 4 minutes at Safe
	// and 6 at Attack. 30 minutes leave the Safe plan 21 for the spider and 7
	// for the passive scan, about 25,000 requests at 20 a second.
	{scanner: "zap", level: job.Safe, route: RouteDirect}: {Deadline: 30 * time.Minute, Rate: gentle, PerStartURL: true},
	// Two hours leave the Attack plan 14 minutes each for the spider, the
	// Client Spider and the passive scan, and 76 for the active scan, which
	// sends dozens of payloads per parameter and is the part that grows with
	// a real site. Its browsers took the test site's Attack run from 41 s to
	// 63 s with the DOM XSS rule's Firefox, and to 106 s with the Client
	// Spider's too.
	{scanner: "zap", level: job.Attack, route: RouteDirect}: {Deadline: 2 * time.Hour, Rate: gentle, PerStartURL: true},
	// A Safe job runs nuclei alone, which sends about 18,300 requests per
	// start URL, about 15 minutes at 20 a second (13 measured on the test
	// target). 45 minutes is about three times that, so a site slow enough to
	// hold 4 requests in flight to 8 a second, half a second an answer, still
	// finishes, in 38.
	{scanner: "nuclei", level: job.Safe, route: RouteDirect}: {Deadline: 45 * time.Minute, Rate: gentle, PerStartURL: true},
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
	// its share times the job out with its findings partial. ZAP's Attack job
	// has 2 hours a start URL, so this one makes no scan longer.
	{scanner: "nuclei", level: job.Attack, route: RouteDirect}: {Deadline: 90 * time.Minute, Rate: gentle, PerStartURL: true},
	// testssl.sh runs the same checks at both levels, about 105 s for one
	// host on the test target, and tests a job's hosts and ports one after
	// another, so a start URL adds at most one such run. Ten minutes is five
	// times that. It takes no rate and sends few requests, so gentle only
	// keeps its job's rate positive.
	{scanner: "testssl", level: job.Safe, route: RouteDirect}:   {Deadline: 10 * time.Minute, Rate: gentle, PerStartURL: true},
	{scanner: "testssl", level: job.Attack, route: RouteDirect}: {Deadline: 10 * time.Minute, Rate: gentle, PerStartURL: true},
	// At Safe feroxbuster requests each of common.txt's 4,751 words in the
	// start URL's directory and goes no deeper, about 4 minutes at 20 a
	// second: a run in the contract's test stack sent the test target 4,760
	// requests in 245 s. 20 minutes is five times that, so a site that
	// answers 8 a second still finishes, in 10. It scans a job's start URLs
	// one after another.
	{scanner: "feroxbuster", level: job.Safe, route: RouteDirect}: {Deadline: 20 * time.Minute, Rate: gentle, PerStartURL: true},
	// At Attack it requests raft-small-words.txt's 43,007 words with
	// common.txt's, 43,897 once each, about 37 minutes at 20 a second, and
	// then again in each directory it finds there (depth 2). A contract run
	// of 2026-12-07, before its Attack moved to 1,000 a second, scanned four
	// directories of the test target, 175,529 requests in a 358 s Attack job
	// at 500 a second, which take 2 hours 26 minutes at 20. Four hours cover
	// those four with 94 minutes to spare, and up to six directories at 20 a
	// second, or two at 8 (91 minutes each). A site with more ends timed out
	// with the paths found so far, since the recursion's time grows with
	// every directory it finds. The 4 hours are the whole job's, whatever the
	// number of start URLs, as the owner was told (R18): at 4 hours a start
	// URL a scan of five would hold the queue, which runs one scan at a
	// time, for 20 hours (R30). A job of several start URLs, which it scans
	// one after another, ends timed out with the paths found so far. A scan
	// lasts as long as its longest job, so at Attack, which the owner opts
	// into, feroxbuster can run up to two hours past ZAP's deadline for one
	// start URL.
	{scanner: "feroxbuster", level: job.Attack, route: RouteDirect}: {Deadline: 4 * time.Hour, Rate: gentle},

	// Through Tor every job runs at torRate, and its deadline is the whole
	// job's, never multiplied by the start URLs: a Tor scan takes hours
	// already, the owner set its ceiling at 4 to 6 hours, and 6 hours
	// multiplied by 20 start URLs would let one scan hold the queue for 120.
	// A job that runs out ends timed out, with its findings kept as partial.
	//
	// ZAP's plan shares the 6 hours among its jobs as it shares its direct
	// deadline, about 108,000 requests at 5 a second.
	{scanner: "zap", level: job.Safe, route: RouteTor}:   {Deadline: 6 * time.Hour, Rate: torRate},
	{scanner: "zap", level: job.Attack, route: RouteTor}: {Deadline: 6 * time.Hour, Rate: torRate},
	// nuclei's Safe run, about 18,300 requests a start URL, takes about an
	// hour a start URL at 5 a second, so 6 hours cover five. An Attack job
	// keeps katana's crawl, which the key check and the fuzzing take their
	// URLs from (R22), though katana's browser loads each page's resources
	// at once, as many as the page asks for, above the Tor rate, whatever
	// the job's rate says.
	{scanner: "nuclei", level: job.Safe, route: RouteTor}:   {Deadline: 6 * time.Hour, Rate: torRate},
	{scanner: "nuclei", level: job.Attack, route: RouteTor}: {Deadline: 6 * time.Hour, Rate: torRate},
	// testssl.sh sends few requests but opens a connection for each of its
	// checks, and each waits on a Tor circuit, so a host takes many times the
	// 105 s it takes directly. The design gives it 2 hours, not measured
	// through Tor.
	{scanner: "testssl", level: job.Safe, route: RouteTor}:   {Deadline: 2 * time.Hour, Rate: torRate},
	{scanner: "testssl", level: job.Attack, route: RouteTor}: {Deadline: 2 * time.Hour, Rate: torRate},
	// Through Tor feroxbuster requests Safe's common.txt at both levels, and
	// Attack keeps its recursion (R21). Attack's list is 43,897 words a
	// directory, about 2.4 hours each at 5 a second, so 6 hours would end most
	// Tor Attack runs timed out after two directories. common.txt's 4,751
	// words take about 16 minutes a directory, so 6 hours cover about 22
	// start URLs and directories found.
	{scanner: "feroxbuster", level: job.Safe, route: RouteTor}:   {Deadline: 6 * time.Hour, Rate: torRate},
	{scanner: "feroxbuster", level: job.Attack, route: RouteTor}: {Deadline: 6 * time.Hour, Rate: torRate},
}
