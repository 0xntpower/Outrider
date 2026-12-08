package egress

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"net/textproto"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"outrider/internal/finding"
)

// Resolver looks up the addresses of a host name. *net.Resolver implements
// it.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// DialFunc connects to address on network, as net.Dialer.DialContext does.
type DialFunc func(ctx context.Context, network, address string) (net.Conn, error)

const (
	// resolveTimeout bounds one lookup of a host's addresses.
	resolveTimeout = 5 * time.Second
	// dialTimeout bounds the dials of one host's vetted addresses together.
	dialTimeout = 10 * time.Second
	// forwardTimeout bounds one plain HTTP request upstream, from its dial to
	// the last byte of the response.
	forwardTimeout = 5 * time.Minute
	// maxHostLen is the longest DNS name. A longer host is malformed, which
	// also bounds the size of a refusal record.
	maxHostLen = 253
)

// Proxy is the scanners' only way out. It is an HTTP forward proxy that
// admits a CONNECT tunnel, or a plain HTTP request in absolute form, only to
// a host and port in the current scan's scope. It reads the scope file on
// every request, so no scope file refuses everything. It runs in one of two
// modes.
//
// In direct mode, with SOCKS unset, it admits a host only when every address
// the host resolves to is public or inside TestAllow. It resolves a host once
// per connection and dials the addresses it checked, so a second DNS answer
// cannot swap in a private address, and it never resolves a host out of
// scope. It refuses everything under a scope with Isolation, a Tor scan's,
// which would otherwise leave from the install's own address.
//
// In Tor mode, with SOCKS set, it never resolves a name and dials nothing but
// SOCKS, Tor's SOCKS5 port. It asks Tor for each host by name, so the exit
// resolves it, with the scope's Isolation as the user name and the client's
// address as the password, which gives each scan and each scanner circuits
// of their own. It refuses everything under a scope without Isolation,
// judges an address only when the host is an IP literal, sends plain HTTP
// through one transport per scan and client, and answers a CONNECT it refuses
// or cannot carry with its status alone.
//
// In either mode it writes no answer of its own to a plain HTTP request: one
// it refuses or cannot carry finds the client's connection closed without a
// byte, as a site that refuses connections leaves it, since a scanner reads
// whatever answers such a request as the site's own page. It never follows a
// redirect: a client that follows one sends a new request, which is checked
// afresh. An origin-form GET /healthz answers 200, for the image's health
// check. RunProbes, run beside it, fetches a scan's start URLs when the
// server asks.
//
// Every decision is a JSON log line. Each refused host, port and reason also
// goes once per scan into that scan's refusal log in LogDir, at most
// maxRefusals of them, and the logs of other scans are removed when the scope
// names a new scan. A CONNECT tunnel belongs to the scan whose scope admitted
// it, and closes once egress reads a scope that names another scan or none,
// as do the pooled connections of Tor mode's plain HTTP.
//
// Set the exported fields before the first request and leave them alone
// after: Logger is required, Resolver and Dial in direct mode, and SOCKSDial
// in Tor mode, which never calls Resolver or Dial. A Proxy is safe for
// concurrent use and must not be copied after first use.
type Proxy struct {
	// ScopePath is the scope file the server writes.
	ScopePath string
	// LogDir holds the refusal logs, one per scan.
	LogDir string
	// Resolver resolves host names, net.DefaultResolver in production.
	Resolver Resolver
	// Dial connects to a vetted address, which is always an IP literal and a
	// port: (&net.Dialer{}).DialContext in production.
	Dial DialFunc
	// TestAllow admits the addresses inside it although they are not public.
	// Only a test sets it. The zero value admits nothing extra.
	TestAllow netip.Prefix
	// Logger receives every decision.
	Logger *slog.Logger
	// SOCKS is Tor's SOCKS5 port. Set, it puts the proxy in Tor mode.
	SOCKS netip.AddrPort
	// SOCKSDial connects to SOCKS, (&net.Dialer{}).DialContext in production.
	SOCKSDial DialFunc

	transportOnce sync.Once
	transport     *http.Transport

	mu sync.Mutex
	// scanID is the scan the scope named when egress last read it, 0 for no
	// scope: the scan whose refusals logged holds, and the one scan whose
	// tunnels stay open. logged is nil until a scope is read, and again once
	// one is not there.
	scanID  int64
	logged  map[refusalKey]struct{}
	tunnels map[*tunnel]struct{}
	// torTransports carry Tor mode's plain HTTP, one per scan and client.
	torTransports map[torClient]*http.Transport
	// closed is set by CloseTunnels, and refuses every tunnel after it.
	closed bool
}

// refusalKey is what makes two refusals the same in one scan's log.
type refusalKey struct {
	host   string
	port   int
	reason string
}

// destination is where a request asks egress to connect.
type destination struct {
	method string
	// host is ASCII, normalized as finding.NormalizeHost spells it, without
	// an IPv6 literal's brackets.
	host      string
	port      int
	plainHTTP bool
}

func (d destination) String() string {
	return net.JoinHostPort(d.host, strconv.Itoa(d.port))
}

// errUnreachable marks a host none of whose vetted addresses answered a dial.
var errUnreachable = errors.New("unreachable")

// refusalError is a refusal found while connecting, after the scope admitted
// the destination.
type refusalError struct {
	reason string
	err    error
}

func (e *refusalError) Error() string { return e.reason + ": " + e.err.Error() }
func (e *refusalError) Unwrap() error { return e.err }

// ServeHTTP serves one request: CONNECT host:port, a plain HTTP request in
// absolute form, or an origin-form GET /healthz. Anything else is a 400.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodConnect:
		p.serveConnect(w, r)
	case r.URL.IsAbs():
		p.serveForward(w, r)
	case r.Method == http.MethodGet && r.URL.Path == "/healthz":
		w.WriteHeader(http.StatusOK)
	default:
		p.answer(w, "egress serves CONNECT host:port and plain HTTP requests in absolute form", http.StatusBadRequest)
	}
}

// serveConnect checks a CONNECT, connects upstream and tunnels the client's
// connection to it.
func (p *Proxy) serveConnect(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	d, err := connectDestination(r)
	if err != nil {
		p.badRequest(ctx, w, r, false, err)
		return
	}
	s, ok := p.admit(ctx, w, d)
	if !ok {
		return
	}
	upstream, err := p.dialUpstream(ctx, s, r, d)
	if err != nil {
		p.failed(ctx, w, s, d, err)
		return
	}
	args := []any{"method", d.method, "host", d.host, "port", d.port, "decision", "allowed", "scan_id", s.ScanID}
	if !p.torMode() {
		// In Tor mode the upstream is Tor's SOCKS port, which says nothing of
		// the site.
		args = append(args, "address", upstream.RemoteAddr().String())
	}
	p.Logger.InfoContext(ctx, "connection allowed", args...)
	p.tunnel(ctx, w, s.ScanID, d, upstream)
}

// serveForward checks a plain HTTP request in absolute form and forwards it
// through a transport, whose dial vets the host's addresses or goes through
// Tor. The scope is checked here on every request, since a pooled connection
// skips the dial.
func (p *Proxy) serveForward(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	d, err := forwardDestination(r)
	if err != nil {
		p.badRequest(ctx, w, r, true, err)
		return
	}
	s, ok := p.admit(ctx, w, d)
	if !ok {
		return
	}
	transport, err := p.roundTripper(s, r)
	if err != nil {
		p.failed(ctx, w, s, d, err)
		return
	}
	ctx, cancel := context.WithTimeout(ctx, forwardTimeout)
	defer cancel()
	// A Transport never follows a redirect, only a Client does.
	resp, err := transport.RoundTrip(outbound(ctx, r))
	if err != nil {
		p.failed(ctx, w, s, d, err)
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusSwitchingProtocols {
		// The Upgrade header never went upstream, and a switched connection
		// would be a tunnel no idle bound covers.
		p.failed(ctx, w, s, d, errors.New("upstream switched protocols unasked"))
		return
	}
	p.Logger.InfoContext(ctx, "connection allowed", "method", d.method, "host", d.host, "port", d.port,
		"decision", "allowed", "scan_id", s.ScanID)
	removeHopHeaders(resp.Header)
	maps.Copy(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	if _, err := io.Copy(w, resp.Body); err != nil {
		// The status line has gone out, so the client can only be cut off.
		p.Logger.WarnContext(ctx, "forwarding a response failed", "host", d.host, "port", d.port,
			"scan_id", s.ScanID, "error", err)
	}
}

// connectDestination reads the target of a CONNECT, which must be host:port
// and nothing else.
func connectDestination(r *http.Request) (destination, error) {
	if r.URL.Host == "" || r.RequestURI != r.URL.Host {
		return destination{}, fmt.Errorf("CONNECT target %q is not host:port", r.RequestURI)
	}
	host, port, err := net.SplitHostPort(r.URL.Host)
	if err != nil {
		return destination{}, fmt.Errorf("CONNECT target %q is not host:port: %w", r.RequestURI, err)
	}
	return newDestination(r.Method, host, port, false)
}

// forwardDestination reads the target of a plain HTTP request in absolute
// form. Only http URLs are forwarded, on port 80 unless the URL names one.
func forwardDestination(r *http.Request) (destination, error) {
	if r.URL.Scheme != "http" {
		return destination{}, fmt.Errorf("egress forwards only http URLs, and tunnels the rest through CONNECT, not %q", r.URL.Scheme)
	}
	port := r.URL.Port()
	if port == "" {
		port = "80"
	}
	return newDestination(r.Method, r.URL.Hostname(), port, true)
}

// newDestination validates a host and port taken from a request. The host
// must be ASCII, so an internationalized name comes in its xn-- form and is
// lower-cased like any other. A host that is not ASCII is refused rather than
// converted: http.Transport converts it with its own copy of the IDNA tables,
// so a conversion here could judge a name other than the one dialed (U+0130
// lower-cases to an ASCII i, but UTS 46 maps it to i and U+0307).
func newDestination(method, host, port string, plainHTTP bool) (destination, error) {
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return destination{}, fmt.Errorf("port %q is not a number from 1 to 65535", port)
	}
	for i := range len(host) {
		if host[i] >= utf8.RuneSelf {
			return destination{}, fmt.Errorf("host %q is not ASCII: egress takes an internationalized name only in its xn-- form", host)
		}
	}
	host = finding.NormalizeHost(host)
	if host == "" || len(host) > maxHostLen {
		return destination{}, fmt.Errorf("host %q is empty or longer than %d bytes", host, maxHostLen)
	}
	return destination{method: method, host: host, port: n, plainHTTP: plainHTTP}, nil
}

// admit reads the scope and checks d against it. When it refuses d it has
// replied to w, and ok is false.
func (p *Proxy) admit(ctx context.Context, w http.ResponseWriter, d destination) (Scope, bool) {
	s, found, err := ReadScope(p.ScopePath)
	if err != nil {
		p.Logger.ErrorContext(ctx, "cannot read the scope, refusing", "method", d.method, "host", d.host,
			"port", d.port, "error", err)
		p.reply(ctx, w, d.plainHTTP, "egress cannot read the scan's scope", http.StatusServiceUnavailable)
		return Scope{}, false
	}
	if !found {
		p.noScan(ctx)
		p.refuse(ctx, w, nil, d, ReasonNoScan, nil)
		return Scope{}, false
	}
	p.noteScan(ctx, s.ScanID)
	if ok, reason := p.admits(s, d); !ok {
		p.refuse(ctx, w, &s, d, reason, nil)
		return Scope{}, false
	}
	return s, true
}

// admits reports whether s admits d in the proxy's mode, and when it does
// not, the Reason constant that says why.
func (p *Proxy) admits(s Scope, d destination) (bool, string) {
	if p.torMode() {
		return p.admitsThroughTor(s, d)
	}
	if s.Isolation != "" {
		return false, ReasonTorScope
	}
	return s.Admits(d.host, d.port, d.plainHTTP)
}

// dialUpstream connects to d for r under s: through Tor in Tor mode, else to
// d's vetted addresses.
func (p *Proxy) dialUpstream(ctx context.Context, s Scope, r *http.Request, d destination) (net.Conn, error) {
	if !p.torMode() {
		return p.dialVetted(ctx, d.host, d.port)
	}
	auth, err := torAuth(s, r)
	if err != nil {
		return nil, err
	}
	return p.dialThroughTor(ctx, auth, d.String())
}

// roundTripper is the transport r's plain HTTP goes upstream through under s:
// in Tor mode the one of its scan and client, else the one every request
// shares.
func (p *Proxy) roundTripper(s Scope, r *http.Request) (http.RoundTripper, error) {
	if p.torMode() {
		return p.torTransport(s, r)
	}
	return p.forwarder(), nil
}

// failed replies to a request whose connection upstream failed: as a refusal
// for one found while connecting, else with a 502 (reply). A start URL's host
// and port (Scope.Targets) egress could not connect to goes into the scan's
// refusal log as unreachable, unless the client went away first, which may
// have cut the dial short.
func (p *Proxy) failed(ctx context.Context, w http.ResponseWriter, s Scope, d destination, err error) {
	if re, ok := errors.AsType[*refusalError](err); ok {
		p.refuse(ctx, w, &s, d, re.reason, re.err)
		return
	}
	p.Logger.WarnContext(ctx, "upstream failed", "method", d.method, "host", d.host, "port", d.port,
		"scan_id", s.ScanID, "error", err)
	if errors.Is(err, errUnreachable) && ctx.Err() == nil && slices.Contains(s.Targets, d.String()) {
		p.record(ctx, s.ScanID, d, ReasonUnreachable)
	}
	p.reply(ctx, w, d.plainHTTP, "egress could not reach "+d.String(), http.StatusBadGateway)
}

// refuse logs the refusal of d, records it in the scan's refusal log when a
// scan is running (s is not nil), and replies with a 403 and the reason
// (reply). cause, when not nil, is what the refusal found.
func (p *Proxy) refuse(ctx context.Context, w http.ResponseWriter, s *Scope, d destination, reason string, cause error) {
	args := []any{"method", d.method, "host", d.host, "port", d.port, "decision", "refused", "reason", reason}
	if s != nil {
		args = append(args, "scan_id", s.ScanID)
		p.record(ctx, s.ScanID, d, reason)
	}
	if cause != nil {
		args = append(args, "error", cause)
	}
	p.Logger.InfoContext(ctx, "connection refused", args...)
	p.reply(ctx, w, d.plainHTTP, "egress refused "+d.String()+": "+reason, http.StatusForbidden)
}

// badRequest replies to r, which egress cannot read as a destination, with a
// 400 and err (reply). plainHTTP is whether r is a plain HTTP request in
// absolute form.
func (p *Proxy) badRequest(ctx context.Context, w http.ResponseWriter, r *http.Request, plainHTTP bool, err error) {
	p.Logger.InfoContext(ctx, "malformed proxy request", "method", r.Method, "error", err)
	p.reply(ctx, w, plainHTTP, err.Error(), http.StatusBadRequest)
}

// reply ends a request egress refused or could not carry. A CONNECT gets text
// and code (answer), which its client reads as a tunnel that did not open. A
// plain HTTP request in absolute form gets no answer: egress closes the
// client's connection, as a site that refuses connections leaves it. A
// scanner reads whatever answers such a request as the site's own page, and
// would report egress's error page as the site's, its missing security
// headers among them, and count it as the site's answer.
func (p *Proxy) reply(ctx context.Context, w http.ResponseWriter, plainHTTP bool, text string, code int) {
	if !plainHTTP {
		p.answer(w, text, code)
		return
	}
	conn, _, err := http.NewResponseController(w).Hijack()
	if err != nil {
		// The server speaks HTTP/1.1 alone, where a handler that has written
		// nothing can always take its connection over. Should that break,
		// net/http's sentinel still ends the response without an answer,
		// where one would be read as the site's.
		p.Logger.ErrorContext(ctx, "cannot take over the client's connection to close it", "error", err)
		panic(http.ErrAbortHandler)
	}
	// The close's error says only that the client went first.
	conn.Close()
}

// noteScan starts a fresh set of logged refusals when the scope names a scan
// other than the last one seen, closes the tunnels and drops the Tor
// transports of every other scan, and removes their refusal logs.
func (p *Proxy) noteScan(ctx context.Context, scanID int64) {
	p.mu.Lock()
	changed := p.logged == nil || p.scanID != scanID
	var stale []*tunnel
	var staleTransports []*http.Transport
	if changed {
		p.scanID = scanID
		p.logged = make(map[refusalKey]struct{})
		stale = p.otherTunnels(scanID)
		staleTransports = p.dropTransports(scanID)
	}
	p.mu.Unlock()
	if !changed {
		return
	}
	p.Logger.InfoContext(ctx, "scope names a new scan", "scan_id", scanID)
	p.closeStale(ctx, stale)
	closeTransports(staleTransports)
	if err := PruneRefusals(p.LogDir, scanID); err != nil {
		// What is left goes when the next scan starts.
		p.Logger.WarnContext(ctx, "cannot remove the refusal logs of other scans", "scan_id", scanID, "error", err)
	}
}

// noScan forgets the last scan seen, closes every tunnel and drops every Tor
// transport, since no scope file means no scan is running. Scan ids start at
// 1, so no tunnel's or transport's scan is the 0 it leaves.
func (p *Proxy) noScan(ctx context.Context) {
	p.mu.Lock()
	p.scanID, p.logged = 0, nil
	stale := p.otherTunnels(0)
	staleTransports := p.dropTransports(0)
	p.mu.Unlock()
	p.closeStale(ctx, stale)
	closeTransports(staleTransports)
}

// record appends the refusal of d to the scan's refusal log, unless the log
// holds it already, the log holds maxRefusals records, or the scope has moved
// on to another scan since the request read it.
//
// ponytail: the logged refusals live in memory, so after a restart in the
// middle of a scan egress may log a destination a second time and the scan's
// log may pass maxRefusals. Seed them from ReadRefusals in noteScan if that
// ever matters.
//
// ponytail: a tool the worker stopped can still be in its SIGTERM grace when
// the next scan's scope is published, and its last requests are then refused
// under the next scan and logged as its refusals. Only telling the tools
// apart at the proxy would fix it, and a scope that moves on closes the
// stopped tool's tunnels already.
func (p *Proxy) record(ctx context.Context, scanID int64, d destination, reason string) {
	key := refusalKey{host: d.host, port: d.port, reason: reason}
	if !p.claim(scanID, key) {
		return
	}
	err := AppendRefusal(p.LogDir, Refusal{ScanID: scanID, Host: d.host, Port: d.port, Reason: reason, Time: time.Now().UTC()})
	if err != nil {
		// Given back, so the next refusal of d tries again.
		p.unclaim(scanID, key)
		p.Logger.WarnContext(ctx, "cannot record a refusal", "scan_id", scanID, "host", d.host, "port", d.port,
			"reason", reason, "error", err)
	}
}

// claim reports whether the caller should log key for scanID, and marks it
// logged when so.
func (p *Proxy) claim(scanID int64, key refusalKey) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.logged == nil || scanID != p.scanID || len(p.logged) >= maxRefusals {
		return false
	}
	if _, ok := p.logged[key]; ok {
		return false
	}
	p.logged[key] = struct{}{}
	return true
}

// unclaim forgets key after its append failed.
func (p *Proxy) unclaim(scanID int64, key refusalKey) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if scanID == p.scanID {
		delete(p.logged, key)
	}
}

// dialVetted resolves host, refuses it unless every address it resolves to is
// admitted, then dials those addresses in order until one answers. The dialer
// only ever sees an IP literal.
func (p *Proxy) dialVetted(ctx context.Context, host string, port int) (net.Conn, error) {
	addrs, err := p.resolve(ctx, host)
	if err != nil {
		return nil, &refusalError{reason: ReasonResolve, err: err}
	}
	for _, a := range addrs {
		if !p.admitsAddr(a) {
			return nil, &refusalError{reason: ReasonPrivate, err: fmt.Errorf("%s resolves to %s", host, a)}
		}
	}
	ctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	errs := make([]error, 0, len(addrs))
	for _, a := range addrs {
		// Dial what IsPublic judged: the IPv4 form of a mapped address, with
		// no zone.
		addr := net.JoinHostPort(a.Unmap().WithZone("").String(), strconv.Itoa(port))
		conn, err := p.Dial(ctx, "tcp", addr)
		if err == nil {
			return conn, nil
		}
		errs = append(errs, err)
		// Once the budget is spent, every address left would fail the same
		// way, and an answer may list thousands.
		if ctx.Err() != nil {
			break
		}
	}
	return nil, fmt.Errorf("dial %s port %d: %w: %w", host, port, errUnreachable, errors.Join(errs...))
}

// resolve returns the addresses of host. An IP literal is its own address.
// A name is looked up fully qualified, so no search domain of egress's own
// resolver turns it into another name.
func (p *Proxy) resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if a, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{a}, nil
	}
	ctx, cancel := context.WithTimeout(ctx, resolveTimeout)
	defer cancel()
	addrs, err := p.Resolver.LookupNetIP(ctx, "ip", host+".")
	if err != nil {
		return nil, fmt.Errorf("resolve %s: %w", host, err)
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("resolve %s: no addresses", host)
	}
	return addrs, nil
}

// admitsAddr reports whether egress may connect to a.
func (p *Proxy) admitsAddr(a netip.Addr) bool {
	return IsPublic(a) || p.TestAllow.Contains(a.Unmap().WithZone(""))
}

// forwarder is the transport direct mode's plain HTTP requests go upstream
// through.
func (p *Proxy) forwarder() *http.Transport {
	p.transportOnce.Do(func() {
		p.transport = newForwardTransport(p.dialForward)
	})
	return p.transport
}

// newForwardTransport is a transport for plain HTTP that connects with dial.
// It has no proxy of its own, and it pools connections, which serveForward
// makes safe by checking the scope on every request.
func newForwardTransport(dial DialFunc) *http.Transport {
	return &http.Transport{
		DialContext: dial,
		// The client's Accept-Encoding and the upstream's encoding pass
		// through untouched.
		DisableCompression:  true,
		MaxIdleConns:        64,
		MaxIdleConnsPerHost: 8,
		IdleConnTimeout:     90 * time.Second,
	}
}

// dialForward is the transport's dial. The transport asks for the host and
// port of the request's URL, which serveForward checked against the scope.
func (p *Proxy) dialForward(ctx context.Context, _, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("dial %q: %w", address, err)
	}
	n, err := strconv.Atoi(port)
	if err != nil {
		return nil, fmt.Errorf("dial %q: %w", address, err)
	}
	return p.dialVetted(ctx, finding.NormalizeHost(host), n)
}

// outbound is r as egress sends it upstream: under ctx, and without the
// headers that belong to the hop from the client to egress.
func outbound(ctx context.Context, r *http.Request) *http.Request {
	out := r.Clone(ctx)
	out.RequestURI = ""
	// A client's Connection: close ends its own hop, not egress's pooled one.
	out.Close = false
	removeHopHeaders(out.Header)
	// With no User-Agent at all, the transport would send its own.
	if _, ok := out.Header["User-Agent"]; !ok {
		out.Header.Set("User-Agent", "")
	}
	return out
}

// hopHeaders are the hop-by-hop headers of RFC 9110 section 7.6.1 that are
// not Proxy- headers, all of which removeHopHeaders removes as well.
var hopHeaders = []string{"Connection", "Keep-Alive", "Te", "Trailer", "Transfer-Encoding", "Upgrade"}

// removeHopHeaders removes from h every header that belongs to one hop: those
// that Connection names, the hopHeaders, and every Proxy- header.
func removeHopHeaders(h http.Header) {
	for _, v := range h.Values("Connection") {
		for name := range strings.SplitSeq(v, ",") {
			if name = textproto.TrimString(name); name != "" {
				h.Del(name)
			}
		}
	}
	for _, name := range hopHeaders {
		h.Del(name)
	}
	for name := range h {
		if strings.HasPrefix(http.CanonicalHeaderKey(name), "Proxy-") {
			delete(h, name)
		}
	}
}
