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
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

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
	// tunnelIdle closes a CONNECT tunnel that has moved no byte either way
	// for this long.
	tunnelIdle = 5 * time.Minute
	// maxHostLen is the longest DNS name. A longer host is malformed, which
	// also bounds the size of a refusal record.
	maxHostLen = 253
)

// Proxy is the scanners' only way out. It is an HTTP forward proxy that
// admits a CONNECT tunnel, or a plain HTTP request in absolute form, only to
// a host and port in the current scan's scope, and only when every address
// the host resolves to is public or inside TestAllow. It reads the scope file
// on every request, so no scope file refuses everything.
//
// It resolves a host once per connection and dials the addresses it checked,
// so a second DNS answer cannot swap in a private address, and it never
// resolves a host out of scope. It never follows a redirect: a client that
// follows one sends a new request, which is checked afresh. An origin-form
// GET /healthz answers 200, for the image's health check.
//
// Every decision is a JSON log line. Each refused host, port and reason also
// goes once per scan into that scan's refusal log in LogDir, at most
// maxRefusals of them, and the logs of other scans are removed when the scope
// names a new scan.
//
// Set the exported fields before the first request and leave them alone
// after: Resolver, Dial and Logger are required. A Proxy is safe for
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

	transportOnce sync.Once
	transport     *http.Transport

	mu sync.Mutex
	// scanID is the scan whose refusals logged holds. logged is nil until the
	// first scope is read.
	scanID  int64
	logged  map[refusalKey]struct{}
	tunnels map[*tunnel]struct{}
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
	// host is normalized as finding.NormalizeHost spells it, without an IPv6
	// literal's brackets.
	host      string
	port      int
	plainHTTP bool
}

func (d destination) String() string {
	return net.JoinHostPort(d.host, strconv.Itoa(d.port))
}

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
		http.Error(w, "egress serves CONNECT host:port and plain HTTP requests in absolute form", http.StatusBadRequest)
	}
}

// CloseTunnels closes every open CONNECT tunnel and every tunnel opened after
// it. http.Server.Shutdown leaves hijacked connections alone, so the server
// registers it with RegisterOnShutdown.
func (p *Proxy) CloseTunnels() {
	p.mu.Lock()
	p.closed = true
	open := slices.Collect(maps.Keys(p.tunnels))
	p.mu.Unlock()
	for _, t := range open {
		t.close()
	}
}

// serveConnect checks a CONNECT, dials the vetted upstream and tunnels the
// client's connection to it.
func (p *Proxy) serveConnect(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	d, err := connectDestination(r)
	if err != nil {
		p.badRequest(ctx, w, r, err)
		return
	}
	s, ok := p.admit(ctx, w, d)
	if !ok {
		return
	}
	upstream, err := p.dialVetted(ctx, d.host, d.port)
	if err != nil {
		p.failed(ctx, w, s, d, err)
		return
	}
	p.Logger.InfoContext(ctx, "connection allowed", "method", d.method, "host", d.host, "port", d.port,
		"decision", "allowed", "scan_id", s.ScanID, "address", upstream.RemoteAddr().String())
	p.tunnel(ctx, w, d, upstream)
}

// serveForward checks a plain HTTP request in absolute form and forwards it
// through the transport, whose dial vets the host's addresses. The scope is
// checked here on every request, since a pooled connection skips the dial.
func (p *Proxy) serveForward(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	d, err := forwardDestination(r)
	if err != nil {
		p.badRequest(ctx, w, r, err)
		return
	}
	s, ok := p.admit(ctx, w, d)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, forwardTimeout)
	defer cancel()
	// A Transport never follows a redirect, only a Client does.
	resp, err := p.forwarder().RoundTrip(outbound(ctx, r))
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

// newDestination validates a host and port taken from a request.
func newDestination(method, host, port string, plainHTTP bool) (destination, error) {
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return destination{}, fmt.Errorf("port %q is not a number from 1 to 65535", port)
	}
	host = finding.NormalizeHost(host)
	if host == "" || len(host) > maxHostLen {
		return destination{}, fmt.Errorf("host %q is empty or longer than %d bytes", host, maxHostLen)
	}
	return destination{method: method, host: host, port: n, plainHTTP: plainHTTP}, nil
}

// admit reads the scope and checks d against it. When it refuses d it has
// answered w, and ok is false.
func (p *Proxy) admit(ctx context.Context, w http.ResponseWriter, d destination) (Scope, bool) {
	s, found, err := ReadScope(p.ScopePath)
	if err != nil {
		p.Logger.ErrorContext(ctx, "cannot read the scope, refusing", "method", d.method, "host", d.host,
			"port", d.port, "error", err)
		http.Error(w, "egress cannot read the scan's scope", http.StatusServiceUnavailable)
		return Scope{}, false
	}
	if !found {
		p.refuse(ctx, w, nil, d, ReasonNoScan, nil)
		return Scope{}, false
	}
	p.noteScan(ctx, s.ScanID)
	if ok, reason := s.Admits(d.host, d.port, d.plainHTTP); !ok {
		p.refuse(ctx, w, &s, d, reason, nil)
		return Scope{}, false
	}
	return s, true
}

// failed answers a request whose connection upstream failed: with a 403 for
// a refusal found while connecting, else with a 502.
func (p *Proxy) failed(ctx context.Context, w http.ResponseWriter, s Scope, d destination, err error) {
	if re, ok := errors.AsType[*refusalError](err); ok {
		p.refuse(ctx, w, &s, d, re.reason, re.err)
		return
	}
	p.Logger.WarnContext(ctx, "upstream failed", "method", d.method, "host", d.host, "port", d.port,
		"scan_id", s.ScanID, "error", err)
	http.Error(w, "egress could not reach "+d.String(), http.StatusBadGateway)
}

// refuse logs the refusal of d, records it in the scan's refusal log when a
// scan is running (s is not nil), and answers 403 with the reason. cause, when
// not nil, is what the refusal found.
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
	http.Error(w, "egress refused "+d.String()+": "+reason, http.StatusForbidden)
}

func (p *Proxy) badRequest(ctx context.Context, w http.ResponseWriter, r *http.Request, err error) {
	p.Logger.InfoContext(ctx, "malformed proxy request", "method", r.Method, "error", err)
	http.Error(w, err.Error(), http.StatusBadRequest)
}

// noteScan starts a fresh set of logged refusals when the scope names a scan
// other than the last one seen, and removes the refusal logs of every other
// scan.
func (p *Proxy) noteScan(ctx context.Context, scanID int64) {
	p.mu.Lock()
	changed := p.logged == nil || p.scanID != scanID
	if changed {
		p.scanID = scanID
		p.logged = make(map[refusalKey]struct{})
	}
	p.mu.Unlock()
	if !changed {
		return
	}
	p.Logger.InfoContext(ctx, "scope names a new scan", "scan_id", scanID)
	if err := PruneRefusals(p.LogDir, scanID); err != nil {
		// What is left goes when the next scan starts.
		p.Logger.WarnContext(ctx, "cannot remove the refusal logs of other scans", "scan_id", scanID, "error", err)
	}
}

// record appends the refusal of d to the scan's refusal log, unless the log
// holds it already, the log holds maxRefusals records, or the scope has moved
// on to another scan since the request read it.
//
// ponytail: the logged refusals live in memory, so after a restart in the
// middle of a scan egress may log a destination a second time and the scan's
// log may pass maxRefusals. Seed them from ReadRefusals in noteScan if that
// ever matters.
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
	return nil, fmt.Errorf("dial %s port %d: %w", host, port, errors.Join(errs...))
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

// forwarder is the transport plain HTTP requests go upstream through. It has
// no proxy of its own, and it pools connections, which serveForward makes safe
// by checking the scope on every request.
func (p *Proxy) forwarder() *http.Transport {
	p.transportOnce.Do(func() {
		p.transport = &http.Transport{
			DialContext: p.dialForward,
			// The client's Accept-Encoding and the upstream's encoding pass
			// through untouched.
			DisableCompression:  true,
			MaxIdleConns:        64,
			MaxIdleConnsPerHost: 8,
			IdleConnTimeout:     90 * time.Second,
		}
	})
	return p.transport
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

// tunnel hijacks the client's connection, answers 200 and copies bytes both
// ways between it and upstream until either side closes, the tunnel moves no
// byte for tunnelIdle, or CloseTunnels runs. It closes both connections
// before it returns.
func (p *Proxy) tunnel(ctx context.Context, w http.ResponseWriter, d destination, upstream net.Conn) {
	client, brw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		upstream.Close()
		p.Logger.ErrorContext(ctx, "cannot take over the client's connection", "host", d.host, "port", d.port, "error", err)
		http.Error(w, "egress cannot open a tunnel", http.StatusInternalServerError)
		return
	}
	t := &tunnel{client: client, upstream: upstream, start: time.Now()}
	defer t.close()
	if !p.track(t) {
		p.Logger.InfoContext(ctx, "egress is shutting down, closing a new tunnel", "host", d.host, "port", d.port)
		return
	}
	defer p.untrack(t)
	// A hijacked connection keeps the read and write deadlines the server set
	// for the request.
	if err := client.SetDeadline(time.Time{}); err != nil {
		p.Logger.WarnContext(ctx, "cannot clear the client's deadlines, closing the tunnel", "host", d.host, "port", d.port, "error", err)
		return
	}
	if _, err := io.WriteString(client, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
		p.Logger.WarnContext(ctx, "cannot answer the CONNECT, closing the tunnel", "host", d.host, "port", d.port, "error", err)
		return
	}
	// The client may have sent more than the CONNECT already, and the
	// hijack's reader holds it.
	ended := t.run(ctx, p.Logger, brw.Reader)
	p.Logger.DebugContext(ctx, "tunnel closed", "host", d.host, "port", d.port, "error", ended)
}

// track adds t to the open tunnels, unless CloseTunnels has run.
func (p *Proxy) track(t *tunnel) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return false
	}
	if p.tunnels == nil {
		p.tunnels = make(map[*tunnel]struct{})
	}
	p.tunnels[t] = struct{}{}
	return true
}

func (p *Proxy) untrack(t *tunnel) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.tunnels, t)
}

// tunnel is one CONNECT tunnel: the client's connection and the one egress
// opened upstream. Its methods are safe for concurrent use.
type tunnel struct {
	client, upstream net.Conn
	start            time.Time
	// last is when a byte last moved either way, as time since start.
	last atomic.Int64
}

// close closes both ends. Their errors say only that an end was closed
// already, by its peer or by an earlier close.
func (t *tunnel) close() {
	t.client.Close()
	t.upstream.Close()
}

// run copies fromClient to upstream and upstream to the client until one copy
// ends or the tunnel idles, closes both ends, and waits for both copies. It
// returns the error that ended the first copy, nil for an EOF.
func (t *tunnel) run(ctx context.Context, logger *slog.Logger, fromClient io.Reader) error {
	done := make(chan error)
	t.pipe(ctx, logger, done, t.upstream, fromClient)
	t.pipe(ctx, logger, done, t.client, t.upstream)
	idle := time.NewTimer(tunnelIdle)
	defer idle.Stop()
	var ended error
	for running := 2; running > 0; {
		select {
		case err := <-done:
			if running == 2 {
				ended = err
			}
			running--
			idle.Stop()
			t.close()
		case <-idle.C:
			if quiet := t.quiet(); quiet < tunnelIdle {
				idle.Reset(tunnelIdle - quiet)
				continue
			}
			logger.InfoContext(ctx, "closing an idle tunnel", "idle", tunnelIdle.String())
			t.close()
		}
	}
	return ended
}

// pipe copies src to dst in a goroutine that run owns, marking the tunnel
// active on every read, and sends the copy's end on done. The copy stops on
// EOF, on an error, or when the tunnel closes its ends. A panic is logged and
// ends the copy like an error.
func (t *tunnel) pipe(ctx context.Context, logger *slog.Logger, done chan<- error, dst io.Writer, src io.Reader) {
	go func() {
		var err error
		defer func() {
			if v := recover(); v != nil {
				logger.ErrorContext(ctx, "tunnel copy panicked", "panic", v, "stack", string(debug.Stack()))
				err = fmt.Errorf("tunnel copy panicked: %v", v)
			}
			done <- err
		}()
		_, err = io.Copy(dst, activeReader{r: src, t: t})
	}()
}

func (t *tunnel) touch() {
	t.last.Store(int64(time.Since(t.start)))
}

// quiet is how long the tunnel has moved no byte.
func (t *tunnel) quiet() time.Duration {
	return time.Since(t.start) - time.Duration(t.last.Load())
}

// activeReader marks its tunnel active whenever a read returns bytes.
type activeReader struct {
	r io.Reader
	t *tunnel
}

func (a activeReader) Read(b []byte) (int, error) {
	n, err := a.r.Read(b)
	if n > 0 {
		a.t.touch()
	}
	return n, err
}
