package egress

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"time"

	"golang.org/x/net/proxy"

	"outrider/internal/finding"
)

// torDialTimeout bounds one connection through Tor: the SOCKS handshake, the
// circuit Tor builds for credentials it has not seen, and the exit's
// connection to the site, which Tor tries again on another circuit when an
// exit fails.
const torDialTimeout = time.Minute

// errScopeMovedOn is a plain HTTP request whose scan the scope stopped naming
// after the request read it.
var errScopeMovedOn = errors.New("the scope has moved on from the request's scan")

// torClient is one scanner of one scan, by the address it connects from, under
// one nonce: the unit Tor mode isolates. A scope rewritten with a new nonce
// moves the scan's plain HTTP to new credentials, as its new tunnels are.
type torClient struct {
	scanID    int64
	isolation string
	addr      string
}

// torMode reports whether p sends everything through Tor.
func (p *Proxy) torMode() bool {
	return p.SOCKS.IsValid()
}

// admitsThroughTor is admit's check in Tor mode. A scope without an isolation
// nonce admits nothing, since its scan would share circuits with other
// streams. A name goes to Tor unjudged and the exit resolves it, so only an
// IP literal's address must be public or inside TestAllow.
func (p *Proxy) admitsThroughTor(s Scope, d destination) (bool, string) {
	if s.Isolation == "" {
		return false, ReasonNoIsolation
	}
	if ok, reason := s.Admits(d.host, d.port, d.plainHTTP); !ok {
		return false, reason
	}
	if a, err := netip.ParseAddr(d.host); err == nil && !p.admitsAddr(a) {
		return false, ReasonPrivate
	}
	return true, ""
}

// torAuth is r's SOCKS credentials under s: the scan's nonce as the user name
// and the client's address as the password. Tor gives each pair of
// credentials circuits of their own (IsolateSOCKSAuth), so each scan and each
// of its scanners leaves through its own.
func torAuth(s Scope, r *http.Request) (*proxy.Auth, error) {
	client, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return nil, fmt.Errorf("client address %q: %w", r.RemoteAddr, err)
	}
	return &proxy.Auth{User: s.Isolation, Password: client}, nil
}

// dialThroughTor connects to address, a host and port the scope admitted, as
// a SOCKS5 CONNECT to Tor with auth. The CONNECT carries the host as given,
// so a name goes out as a name (address type 3) for the exit to resolve, and
// the only dial is SOCKSDial's to the SOCKS port. Every failure is
// errUnreachable, and nothing tries another way.
func (p *Proxy) dialThroughTor(ctx context.Context, auth *proxy.Auth, address string) (net.Conn, error) {
	dialer, err := proxy.SOCKS5("tcp", p.SOCKS.String(), auth, socksForward(p.SOCKSDial))
	if err != nil {
		return nil, fmt.Errorf("SOCKS5 dialer for %s: %w", p.SOCKS, err)
	}
	cd, ok := dialer.(proxy.ContextDialer)
	if !ok {
		return nil, fmt.Errorf("the SOCKS5 dialer for %s takes no context", p.SOCKS)
	}
	ctx, cancel := context.WithTimeout(ctx, torDialTimeout)
	defer cancel()
	conn, err := cd.DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, fmt.Errorf("connect to %s through Tor: %w: %w", address, errUnreachable, err)
	}
	return conn, nil
}

// dialTor is a transport's dial through Tor with auth. The transport asks for
// the host and port of a URL the scope admitted.
func (p *Proxy) dialTor(auth *proxy.Auth) DialFunc {
	return func(ctx context.Context, _, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, fmt.Errorf("dial %q: %w", address, err)
		}
		return p.dialThroughTor(ctx, auth, net.JoinHostPort(finding.NormalizeHost(host), port))
	}
}

// socksForward is how the SOCKS5 dialer reaches Tor's SOCKS port: through
// SOCKSDial, under the context of the request it connects for.
type socksForward DialFunc

func (f socksForward) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return f(ctx, network, address)
}

// Dial completes proxy.Dialer. proxy.SOCKS5 calls DialContext whenever the
// forward dialer has it, and a dial without a context would have no deadline.
func (socksForward) Dial(string, string) (net.Conn, error) {
	return nil, errors.New("egress reaches Tor only with a context")
}

// torTransport returns the transport for r's plain HTTP under s, one per scan
// and client, made on first use with that pair's credentials, since a pooled
// connection keeps the credentials it was opened with. A scope that has moved
// on from s since r read it gets none, as a tunnel gets no slot (track).
func (p *Proxy) torTransport(s Scope, r *http.Request) (http.RoundTripper, error) {
	auth, err := torAuth(s, r)
	if err != nil {
		return nil, err
	}
	key := torClient{scanID: s.ScanID, isolation: s.Isolation, addr: auth.Password}
	p.mu.Lock()
	defer p.mu.Unlock()
	if s.ScanID != p.scanID {
		return nil, errScopeMovedOn
	}
	if tr, ok := p.torTransports[key]; ok {
		return tr, nil
	}
	tr := newForwardTransport(p.dialTor(auth))
	if p.torTransports == nil {
		p.torTransports = make(map[torClient]*http.Transport)
	}
	p.torTransports[key] = tr
	return tr, nil
}

// dropTransports removes the Tor transports of every scan but scanID and
// returns them, for the caller to close once it has let go of p.mu, which it
// holds.
func (p *Proxy) dropTransports(scanID int64) []*http.Transport {
	var stale []*http.Transport
	for key, tr := range p.torTransports {
		if key.scanID != scanID {
			stale = append(stale, tr)
			delete(p.torTransports, key)
		}
	}
	return stale
}

// closeTransports closes the pooled connections of stale, the transports of
// scans the scope no longer names.
//
// ponytail: a request still running on one of them hands its connection back
// when it ends, where no request can take it again, and it closes after
// IdleConnTimeout. Close a dropped transport after its last request if that
// minute and a half of an open stream to Tor ever matters.
func closeTransports(stale []*http.Transport) {
	for _, tr := range stale {
		tr.CloseIdleConnections()
	}
}

// answer writes an error answer: in Tor mode its status alone, since the text
// names egress and the destination and a scanner could copy it into a request
// to the site (vector H3), else the status and text, as http.Error writes
// them.
func (p *Proxy) answer(w http.ResponseWriter, text string, code int) {
	if p.torMode() {
		w.WriteHeader(code)
		return
	}
	http.Error(w, text, code)
}
