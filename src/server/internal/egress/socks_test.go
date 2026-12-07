package egress_test

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"
)

// SOCKS5 (RFC 1928) and its user name and password authentication (RFC 1929),
// as much of them as the fake speaks.
const (
	socksVersion     = 5
	socksUserPass    = 2
	socksNoMethod    = 0xff
	socksConnect     = 1
	socksIPv4        = 1
	socksName        = 3
	socksIPv6        = 4
	socksSucceeded   = 0
	socksRefused     = 5
	userPassVersion  = 1
	userPassAccepted = 0
)

// socksRequest is what the fake SOCKS5 server saw of one CONNECT.
type socksRequest struct {
	addrType byte
	host     string
	port     int
	user     string
	password string
}

// socksConn is one connection that got as far as a CONNECT, and a channel
// closed once the client, egress, closes it.
type socksConn struct {
	request socksRequest
	closed  chan struct{}
}

// fakeSOCKS is a SOCKS5 server on loopback that stands in for Tor. It demands
// user name and password authentication, records every CONNECT, and either
// refuses it with reply 5 or connects it to its upstream and pipes bytes both
// ways. It refuses until forwardTo names an upstream, and the CONNECTs
// refuseFirst counts after that. Its methods are safe for concurrent use.
type fakeSOCKS struct {
	t    *testing.T
	ln   net.Listener
	addr netip.AddrPort
	wg   sync.WaitGroup

	mu       sync.Mutex
	upstream string
	// refusing is how many more CONNECTs to refuse before forwarding.
	refusing int
	accepted int
	conns    []*socksConn
	live     map[net.Conn]struct{}
	stopped  bool
}

// startFakeSOCKS starts a fake SOCKS5 server that refuses every CONNECT, and
// stops it when the test ends.
func startFakeSOCKS(t *testing.T) *fakeSOCKS {
	t.Helper()
	ln := listenLoopback(t)
	tcp, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("listener address %v is not TCP", ln.Addr())
	}
	s := &fakeSOCKS{t: t, ln: ln, addr: tcp.AddrPort(), live: map[net.Conn]struct{}{}}
	s.wg.Go(s.accept)
	t.Cleanup(s.stop)
	return s
}

// forwardTo connects every later CONNECT to upstream, or refuses it when
// upstream is empty.
func (s *fakeSOCKS) forwardTo(upstream string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.upstream = upstream
}

func (s *fakeSOCKS) refuse() { s.forwardTo("") }

// refuseFirst refuses the next n CONNECTs, then forwards again.
func (s *fakeSOCKS) refuseFirst(n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refusing = n
}

// seen returns how many connections the fake accepted and the CONNECT each
// carried.
func (s *fakeSOCKS) seen() (accepted int, requests []socksRequest) {
	s.mu.Lock()
	defer s.mu.Unlock()
	requests = make([]socksRequest, 0, len(s.conns))
	for _, c := range s.conns {
		requests = append(requests, c.request)
	}
	return s.accepted, requests
}

// waitClosed fails the test unless egress closes the i-th connection that
// carried a CONNECT within ten seconds.
func (s *fakeSOCKS) waitClosed(t *testing.T, i int) {
	t.Helper()
	s.mu.Lock()
	if i >= len(s.conns) {
		s.mu.Unlock()
		t.Fatalf("the fake SOCKS server saw %d connections, not %d", len(s.conns), i+1)
	}
	closed := s.conns[i].closed
	s.mu.Unlock()
	select {
	case <-closed:
	case <-time.After(10 * time.Second):
		t.Fatalf("egress kept SOCKS connection %d open", i)
	}
}

func (s *fakeSOCKS) stop() {
	s.ln.Close()
	s.mu.Lock()
	s.stopped = true
	for c := range s.live {
		c.Close()
	}
	s.mu.Unlock()
	s.wg.Wait()
}

func (s *fakeSOCKS) accept() {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		if s.stopped {
			s.mu.Unlock()
			conn.Close()
			return
		}
		s.accepted++
		s.live[conn] = struct{}{}
		s.mu.Unlock()
		s.wg.Go(func() {
			defer func() {
				s.mu.Lock()
				delete(s.live, conn)
				s.mu.Unlock()
				conn.Close()
			}()
			s.serve(conn)
		})
	}
}

// serve answers one connection: the authentication, the CONNECT, and then the
// refusal or the pipe.
func (s *fakeSOCKS) serve(conn net.Conn) {
	req, err := readSOCKSRequest(conn)
	if err != nil {
		s.t.Errorf("fake SOCKS server: %v", err)
		return
	}
	c := &socksConn{request: req, closed: make(chan struct{})}
	s.mu.Lock()
	s.conns = append(s.conns, c)
	upstream := s.upstream
	if s.refusing > 0 {
		s.refusing--
		upstream = ""
	}
	s.mu.Unlock()
	if upstream == "" {
		conn.Write(socksReply(socksRefused))
		return
	}
	up, err := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(s.t.Context(), "tcp", upstream)
	if err != nil {
		s.t.Errorf("fake SOCKS server: connect to %s: %v", upstream, err)
		conn.Write(socksReply(socksRefused))
		return
	}
	defer up.Close()
	if _, err := conn.Write(socksReply(socksSucceeded)); err != nil {
		s.t.Errorf("fake SOCKS server: answer the CONNECT: %v", err)
		return
	}
	s.pipe(c, conn, up)
}

// pipe copies bytes both ways until either side ends, and closes c.closed
// when egress ended it by closing its connection.
func (s *fakeSOCKS) pipe(c *socksConn, conn, up net.Conn) {
	var copies sync.WaitGroup
	toUpstream := make(chan error, 1)
	toEgress := make(chan error, 1)
	copies.Go(func() {
		_, err := io.Copy(up, conn)
		toUpstream <- err
	})
	copies.Go(func() {
		_, err := io.Copy(conn, up)
		toEgress <- err
	})
	select {
	case err := <-toUpstream:
		// io.Copy returns nil at EOF: egress closed its end.
		if err == nil {
			close(c.closed)
		}
	case <-toEgress:
	}
	conn.Close()
	up.Close()
	copies.Wait()
}

// readSOCKSRequest reads the greeting, the RFC 1929 authentication and the
// CONNECT from conn, answering the first two.
func readSOCKSRequest(conn net.Conn) (socksRequest, error) {
	var req socksRequest
	head, err := readN(conn, 2)
	if err != nil {
		return req, fmt.Errorf("read the greeting: %w", err)
	}
	if head[0] != socksVersion {
		return req, fmt.Errorf("greeting of version %d", head[0])
	}
	methods, err := readN(conn, int(head[1]))
	if err != nil {
		return req, fmt.Errorf("read the methods: %w", err)
	}
	if !bytes.Contains(methods, []byte{socksUserPass}) {
		conn.Write([]byte{socksVersion, socksNoMethod})
		return req, fmt.Errorf("client offered methods %v without user name and password", methods)
	}
	if _, err := conn.Write([]byte{socksVersion, socksUserPass}); err != nil {
		return req, fmt.Errorf("choose the method: %w", err)
	}
	if req.user, req.password, err = readUserPass(conn); err != nil {
		return req, err
	}
	if _, err := conn.Write([]byte{userPassVersion, userPassAccepted}); err != nil {
		return req, fmt.Errorf("accept the credentials: %w", err)
	}
	head, err = readN(conn, 4)
	if err != nil {
		return req, fmt.Errorf("read the request: %w", err)
	}
	if head[0] != socksVersion || head[1] != socksConnect {
		return req, fmt.Errorf("request of version %d and command %d, want a CONNECT", head[0], head[1])
	}
	req.addrType = head[3]
	if req.host, err = readSOCKSHost(conn, req.addrType); err != nil {
		return req, err
	}
	port, err := readN(conn, 2)
	if err != nil {
		return req, fmt.Errorf("read the port: %w", err)
	}
	req.port = int(binary.BigEndian.Uint16(port))
	return req, nil
}

// readUserPass reads an RFC 1929 request.
func readUserPass(conn net.Conn) (user, password string, err error) {
	head, err := readN(conn, 2)
	if err != nil {
		return "", "", fmt.Errorf("read the credentials: %w", err)
	}
	if head[0] != userPassVersion {
		return "", "", fmt.Errorf("credentials of version %d", head[0])
	}
	u, err := readN(conn, int(head[1]))
	if err != nil {
		return "", "", fmt.Errorf("read the user name: %w", err)
	}
	n, err := readN(conn, 1)
	if err != nil {
		return "", "", fmt.Errorf("read the password's length: %w", err)
	}
	p, err := readN(conn, int(n[0]))
	if err != nil {
		return "", "", fmt.Errorf("read the password: %w", err)
	}
	return string(u), string(p), nil
}

// readSOCKSHost reads a CONNECT's destination address of type addrType.
func readSOCKSHost(conn net.Conn, addrType byte) (string, error) {
	switch addrType {
	case socksIPv4:
		b, err := readN(conn, 4)
		if err != nil {
			return "", fmt.Errorf("read the IPv4 address: %w", err)
		}
		return netip.AddrFrom4([4]byte(b)).String(), nil
	case socksIPv6:
		b, err := readN(conn, 16)
		if err != nil {
			return "", fmt.Errorf("read the IPv6 address: %w", err)
		}
		return netip.AddrFrom16([16]byte(b)).String(), nil
	case socksName:
		n, err := readN(conn, 1)
		if err != nil {
			return "", fmt.Errorf("read the name's length: %w", err)
		}
		b, err := readN(conn, int(n[0]))
		if err != nil {
			return "", fmt.Errorf("read the name: %w", err)
		}
		return string(b), nil
	}
	return "", fmt.Errorf("unknown address type %d", addrType)
}

func readN(r io.Reader, n int) ([]byte, error) {
	b := make([]byte, n)
	_, err := io.ReadFull(r, b)
	return b, err
}

// socksReply is a CONNECT reply with code and a zero bound address.
func socksReply(code byte) []byte {
	return []byte{socksVersion, code, 0, socksIPv4, 0, 0, 0, 0, 0, 0}
}
