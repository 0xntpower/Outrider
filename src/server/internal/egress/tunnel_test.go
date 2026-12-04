package egress_test

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"outrider/internal/egress"
)

func TestCloseTunnelsEndsEveryTunnel(t *testing.T) {
	f := newFixture(t)
	f.scope(siteScope)
	f.answer("site.example", "93.184.216.34")

	code, _, br := f.connect("site.example:443")
	wantStatus(t, code, http.StatusOK)
	f.proxy.CloseTunnels()
	if _, err := br.ReadByte(); !errors.Is(err, io.EOF) {
		t.Fatalf("read from a closed tunnel = %v, want EOF", err)
	}

	conn, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", f.proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	fmt.Fprint(conn, "CONNECT site.example:443 HTTP/1.1\r\nHost: site.example:443\r\n\r\n")
	if resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect}); err == nil {
		resp.Body.Close()
		t.Fatalf("CONNECT after CloseTunnels answered %s, want the connection closed", resp.Status)
	}
}

// A tool may keep a tunnel it opened for one scan, so the tunnel closes once
// egress reads a scope that names another scan, or none. Until then a request
// that reads the same scope leaves it open.
func TestTunnelClosesWhenTheScopeMovesOn(t *testing.T) {
	for name, move := range map[string]func(*fixture){
		"to another scan": func(f *fixture) {
			f.scope(egress.Scope{ScanID: 8, Hosts: []string{"site.example"}, Ports: []int{443}})
		},
		"to no scan": func(f *fixture) {
			if err := egress.ClearScope(f.scopePath); err != nil {
				f.t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.scope(siteScope)
			f.answer("site.example", "93.184.216.34")
			code, conn, br := f.connect("site.example:443")
			wantStatus(t, code, http.StatusOK)
			code, _, _ = f.connect("elsewhere.example:443")
			wantStatus(t, code, http.StatusForbidden)
			fmt.Fprint(conn, "GET /through HTTP/1.1\r\nHost: site.example\r\n\r\n")
			resp, err := http.ReadResponse(br, nil)
			if err != nil {
				t.Fatalf("the tunnel of the scope's own scan: %v", err)
			}
			if _, err := io.Copy(io.Discard, resp.Body); err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()

			move(f)
			// Any request reads the scope.
			code, _, _ = f.connect("elsewhere.example:443")
			wantStatus(t, code, http.StatusForbidden)
			if _, err := br.ReadByte(); !errors.Is(err, io.EOF) {
				t.Fatalf("read from scan 7's tunnel = %v, want EOF", err)
			}
		})
	}
}

// A tunnel admitted for one scan whose dial outlasts the scope's move to
// another never opens.
func TestTunnelAdmittedBeforeTheScopeMovedNeverOpens(t *testing.T) {
	f := newFixture(t)
	f.scope(siteScope)
	f.answer("site.example", "93.184.216.34")
	dial := f.proxy.Dial
	// The dial runs on the proxy's connection goroutine, where a test may
	// report a failure but not stop.
	f.proxy.Dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		if err := egress.WriteScope(f.scopePath, egress.Scope{ScanID: 8, Hosts: []string{"other.example"}, Ports: []int{443}}); err != nil {
			t.Errorf("move the scope to scan 8: %v", err)
		}
		rec := httptest.NewRecorder()
		f.proxy.ServeHTTP(rec, httptest.NewRequest(http.MethodConnect, "elsewhere.example:443", nil))
		if rec.Code != http.StatusForbidden {
			t.Errorf("CONNECT under scan 8's scope = %d, want 403", rec.Code)
		}
		return dial(ctx, network, address)
	}

	conn, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", f.proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	fmt.Fprint(conn, "CONNECT site.example:443 HTTP/1.1\r\nHost: site.example:443\r\n\r\n")
	if resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect}); err == nil {
		resp.Body.Close()
		t.Fatalf("CONNECT admitted for scan 7 answered %s under scan 8's scope, want the connection closed", resp.Status)
	}
}

// hijackWriter is a ResponseWriter whose Hijack hands over conn, so a test
// can run a tunnel over a net.Pipe inside a synctest bubble.
type hijackWriter struct {
	conn   net.Conn
	header http.Header
	code   int
}

func (w *hijackWriter) Header() http.Header         { return w.header }
func (w *hijackWriter) Write(b []byte) (int, error) { return len(b), nil }
func (w *hijackWriter) WriteHeader(code int)        { w.code = code }
func (w *hijackWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return w.conn, bufio.NewReadWriter(bufio.NewReader(w.conn), bufio.NewWriter(w.conn)), nil
}

type staticResolver map[string][]netip.Addr

func (r staticResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	return r[strings.TrimSuffix(host, ".")], nil
}

// pipeTunnel opens a tunnel to site.example:443 through a new proxy, with
// both of its ends on net.Pipe, after applying opts to the proxy. It returns
// the client's and the upstream's end, and a channel closed once ServeHTTP
// returns.
func pipeTunnel(t *testing.T, opts ...func(*egress.Proxy)) (client *bufio.Reader, clientConn, upstream net.Conn, served <-chan struct{}) {
	t.Helper()
	dir := t.TempDir()
	scope := filepath.Join(dir, "scope.json")
	if err := egress.WriteScope(scope, siteScope); err != nil {
		t.Fatal(err)
	}
	upProxy, upTest := net.Pipe()
	p := &egress.Proxy{
		ScopePath: scope,
		LogDir:    dir,
		Resolver:  staticResolver{"site.example": {netip.MustParseAddr("93.184.216.34")}},
		Dial: func(context.Context, string, string) (net.Conn, error) {
			return upProxy, nil
		},
		Logger: slog.New(slog.DiscardHandler),
	}
	for _, opt := range opts {
		opt(p)
	}
	clientProxy, clientTest := net.Pipe()
	req := httptest.NewRequest(http.MethodConnect, "site.example:443", nil)
	done := make(chan struct{})
	go func() {
		defer close(done)
		p.ServeHTTP(&hijackWriter{conn: clientProxy, header: http.Header{}}, req)
	}()
	br := bufio.NewReader(clientTest)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	wantStatus(t, resp.StatusCode, http.StatusOK)
	return br, clientTest, upTest, done
}

func wantOpen(t *testing.T, served <-chan struct{}) {
	t.Helper()
	synctest.Wait()
	select {
	case <-served:
		t.Fatal("the tunnel closed early")
	default:
	}
}

func wantClosed(t *testing.T, client *bufio.Reader, upstream net.Conn, served <-chan struct{}) {
	t.Helper()
	synctest.Wait()
	select {
	case <-served:
	default:
		t.Fatal("the tunnel is still open")
	}
	if _, err := client.ReadByte(); !errors.Is(err, io.EOF) {
		t.Fatalf("client read = %v, want EOF", err)
	}
	if _, err := upstream.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("upstream read = %v, want EOF", err)
	}
}

// send writes b on from while the test reads it at the other end through to.
func send(t *testing.T, from net.Conn, to io.Reader, b byte) {
	t.Helper()
	go from.Write([]byte{b})
	got := make([]byte, 1)
	if _, err := io.ReadFull(to, got); err != nil || got[0] != b {
		t.Fatalf("read %q, %v, want %q", got, err, b)
	}
}

func TestTunnelClosesAfterFiveIdleMinutes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, clientConn, upstream, served := pipeTunnel(t)

		time.Sleep(4 * time.Minute)
		wantOpen(t, served)
		send(t, clientConn, upstream, 'a')
		time.Sleep(4*time.Minute + 59*time.Second)
		wantOpen(t, served)
		time.Sleep(2 * time.Second)
		wantClosed(t, client, upstream, served)
	})
}

func TestTunnelMovingOneWayStaysOpen(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, _, upstream, served := pipeTunnel(t)

		for range 6 {
			time.Sleep(2 * time.Minute)
			send(t, upstream, client, 'b')
		}
		wantOpen(t, served)
		time.Sleep(5*time.Minute + time.Second)
		wantClosed(t, client, upstream, served)
	})
}

func TestTunnelEndsWhenEitherSideCloses(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, clientConn, upstream, served := pipeTunnel(t)

		send(t, upstream, client, 'c')
		clientConn.Close()
		synctest.Wait()
		select {
		case <-served:
		default:
			t.Fatal("the tunnel is still open after the client left")
		}
		if _, err := upstream.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Fatalf("upstream read = %v, want EOF", err)
		}
	})
}

// panicOnWrite is a connection whose writes panic.
type panicOnWrite struct{ net.Conn }

func (panicOnWrite) Write([]byte) (int, error) { panic("write to upstream") }

func TestTunnelEndsWhenACopyPanics(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		log := &lockedBuffer{}
		client, clientConn, upstream, served := pipeTunnel(t, func(p *egress.Proxy) {
			dial := p.Dial
			p.Dial = func(ctx context.Context, network, address string) (net.Conn, error) {
				c, err := dial(ctx, network, address)
				return panicOnWrite{c}, err
			}
			p.Logger = slog.New(slog.NewJSONHandler(log, nil))
		})

		go clientConn.Write([]byte{'a'})
		wantClosed(t, client, upstream, served)
		if want := `"level":"ERROR","msg":"tunnel copy panicked"`; !strings.Contains(log.String(), want) {
			t.Fatalf("log %s does not hold %s", log, want)
		}
	})
}
