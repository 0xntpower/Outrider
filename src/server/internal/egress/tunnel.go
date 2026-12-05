package egress

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"slices"
	"sync/atomic"
	"time"

	"outrider/internal/platform/safego"
)

const (
	// tunnelIdle closes a CONNECT tunnel that has moved no byte either way
	// for this long.
	tunnelIdle = 5 * time.Minute

	// connectReply answers an admitted CONNECT. The header line is there for
	// nuclei's raw requests (rawhttp), which wait for five bytes after the
	// status line before they read the headers. With nothing but the blank
	// line after it they wait until the site drops the silent connection,
	// about 15 s on Cloudflare, and then fail with EOF.
	connectReply = "HTTP/1.1 200 Connection established\r\nProxy-Agent: outrider-egress\r\n\r\n"
)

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

// otherTunnels returns the open tunnels of every scan but scanID, for the
// caller to close once it has let go of p.mu, which it holds.
func (p *Proxy) otherTunnels(scanID int64) []*tunnel {
	var other []*tunnel
	for t := range p.tunnels {
		if t.scanID != scanID {
			other = append(other, t)
		}
	}
	return other
}

// closeStale closes stale, the tunnels of scans the scope no longer names.
func (p *Proxy) closeStale(ctx context.Context, stale []*tunnel) {
	if len(stale) == 0 {
		return
	}
	p.Logger.InfoContext(ctx, "closing the tunnels of a scan the scope no longer names", "tunnels", len(stale))
	for _, t := range stale {
		t.close()
	}
}

// tunnel hijacks the client's connection, answers 200 and copies bytes both
// ways between it and upstream until either side closes, the tunnel moves no
// byte for tunnelIdle, egress reads a scope that names a scan other than
// scanID, the one whose scope admitted it, or CloseTunnels runs. It closes
// both connections before it returns.
func (p *Proxy) tunnel(ctx context.Context, w http.ResponseWriter, scanID int64, d destination, upstream net.Conn) {
	client, brw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		// The tunnel never opened, so a failed close leaves nothing behind.
		upstream.Close()
		p.Logger.ErrorContext(ctx, "cannot take over the client's connection", "host", d.host, "port", d.port, "error", err)
		http.Error(w, "egress cannot open a tunnel", http.StatusInternalServerError)
		return
	}
	t := &tunnel{scanID: scanID, client: client, upstream: upstream, start: time.Now()}
	defer t.close()
	if why := p.track(t); why != "" {
		p.Logger.InfoContext(ctx, "closing a new tunnel", "host", d.host, "port", d.port, "scan_id", scanID, "reason", why)
		return
	}
	defer p.untrack(t)
	// Hijacker leaves the deadlines the server set for the request to the
	// caller. net/http clears them on a hijack today, and this does not
	// depend on it.
	if err := client.SetDeadline(time.Time{}); err != nil {
		p.Logger.WarnContext(ctx, "cannot clear the client's deadlines, closing the tunnel", "host", d.host, "port", d.port, "error", err)
		return
	}
	if _, err := io.WriteString(client, connectReply); err != nil {
		p.Logger.WarnContext(ctx, "cannot answer the CONNECT, closing the tunnel", "host", d.host, "port", d.port, "error", err)
		return
	}
	// The client may have sent more than the CONNECT already, and the
	// hijack's reader holds it.
	ended := t.run(ctx, p.Logger, brw.Reader)
	p.Logger.DebugContext(ctx, "tunnel closed", "host", d.host, "port", d.port, "error", ended)
}

// track adds t to the open tunnels, and says why not when it may not open:
// CloseTunnels has run, or since t's request read the scope, egress has read
// one that names another scan or none.
func (p *Proxy) track(t *tunnel) (refused string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	switch {
	case p.closed:
		return "egress is shutting down"
	case t.scanID != p.scanID:
		return "the scope has moved on from the tunnel's scan"
	}
	if p.tunnels == nil {
		p.tunnels = make(map[*tunnel]struct{})
	}
	p.tunnels[t] = struct{}{}
	return ""
}

func (p *Proxy) untrack(t *tunnel) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.tunnels, t)
}

// tunnel is one CONNECT tunnel: the client's connection and the one egress
// opened upstream, for the scan whose scope admitted it. Its methods are safe
// for concurrent use.
type tunnel struct {
	scanID           int64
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
// returns the error that ended the first copy, nil for an EOF. A copy that
// panicked is logged and ends the tunnel like an error.
func (t *tunnel) run(ctx context.Context, logger *slog.Logger, fromClient io.Reader) error {
	toUpstream := t.pipe(t.upstream, fromClient)
	toClient := t.pipe(t.client, t.upstream)
	idle := time.NewTimer(tunnelIdle)
	defer idle.Stop()
	var ended error
	for running := 2; running > 0; {
		var err error
		select {
		case err = <-toUpstream:
			// Each channel holds one value, and a nil channel is never ready.
			toUpstream = nil
		case err = <-toClient:
			toClient = nil
		case <-idle.C:
			if quiet := t.quiet(); quiet < tunnelIdle {
				idle.Reset(tunnelIdle - quiet)
				continue
			}
			logger.InfoContext(ctx, "closing an idle tunnel", "idle", tunnelIdle.String())
			t.close()
			continue
		}
		if errors.Is(err, safego.ErrPanic) {
			logger.ErrorContext(ctx, "tunnel copy panicked", "error", err)
		}
		if running == 2 {
			ended = err
		}
		running--
		idle.Stop()
		t.close()
	}
	return ended
}

// pipe copies src to dst in a goroutine that run owns, marking the tunnel
// active on every read, and delivers the copy's end. The copy stops on EOF,
// on an error, or when the tunnel closes its ends.
func (t *tunnel) pipe(dst io.Writer, src io.Reader) <-chan error {
	return safego.Go(func() error {
		_, err := io.Copy(dst, activeReader{r: src, t: t})
		return err
	})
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
