// Package httpguard refuses the requests a web page could make to the server
// through the owner's browser. The server has no login: its owner reaches it
// on loopback or through a private proxy, so this guard is what keeps a page
// the owner happens to visit from driving the API.
//
// Two rules do the work. The Host allowlist stops DNS rebinding, where a page
// points a name it controls at the server and then talks to it as that name.
// Fetch Metadata and a JSON Content-Type stop cross-site writes: a browser
// marks a cross-site request in Sec-Fetch-Site, and one too old to send that
// header must still ask a CORS preflight before it sends JSON to another
// origin, which the server never grants. The write rules hold on every path,
// so the guard never has to agree with a router on which paths are the API.
package httpguard

import (
	"errors"
	"fmt"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// Reasons a request is refused, as logged.
const (
	reasonHost      = "host not allowed"
	reasonCrossSite = "cross-site write"
	reasonNotJSON   = "write is not json"
)

// nameChars are the characters a DNS name, an IPv4 address or a container
// name is made of.
const nameChars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-_"

// loopback are the hosts every Hosts admits on any port or none, as
// parseHostPort normalizes them.
var loopback = []string{"127.0.0.1", "localhost", "::1"}

var errNotHostPort = errors.New("not host or host:port, with an IPv6 address in brackets")

// Hosts is the list of Host header values the server answers besides
// loopback, which it always answers. ParseHosts builds it, and the zero Hosts
// admits loopback only.
//
// A Hosts is never changed once built, so it is safe for concurrent use.
type Hosts struct {
	entries []hostPort
}

// hostPort is a Host value split and normalized: host in lowercase, an IPv6
// address in its canonical form without brackets, and port a number without
// leading zeros, or empty when the value names no port.
type hostPort struct {
	host string
	port string
}

// ParseHosts reads s, a comma-separated list of host or host:port entries as
// OUTRIDER_HOSTS holds them. Space around an entry is ignored. A host is a
// DNS name or an IPv4 address, or an IPv6 address in brackets, and a port is
// a number from 1 to 65535. An empty s is an empty list.
//
// An entry with a port admits that host on that port only. An entry without
// one admits the host on any port, and with no port at all. A Host header
// without a port, which is what a browser sends on its scheme's default port,
// matches only an entry without a port, so a host reached on port 80 or 443
// is listed without one. Hosts compare without regard to case, IPv6 addresses
// compare as addresses, and ports compare as numbers.
//
// An empty entry, or one that is not host or host:port (a scheme, a path, user
// info, a wildcard), is an error that names it.
func ParseHosts(s string) (Hosts, error) {
	if s == "" {
		return Hosts{}, nil
	}
	parts := strings.Split(s, ",")
	entries := make([]hostPort, 0, len(parts))
	for _, part := range parts {
		entry := strings.TrimSpace(part)
		if entry == "" {
			return Hosts{}, fmt.Errorf("%q has an empty entry", s)
		}
		// A pasted URL would otherwise be reported as a bad port.
		if strings.Contains(entry, "/") {
			return Hosts{}, fmt.Errorf("entry %q has a scheme or a path, give host or host:port alone", entry)
		}
		hp, err := parseHostPort(entry)
		if err != nil {
			return Hosts{}, fmt.Errorf("entry %q: %w", entry, err)
		}
		entries = append(entries, hp)
	}
	return Hosts{entries: entries}, nil
}

// String is the list as ParseHosts reads it, normalized and comma-separated.
// Loopback, which every Hosts admits, is not in it, so the zero Hosts is "".
func (h Hosts) String() string {
	parts := make([]string, 0, len(h.entries))
	for _, e := range h.entries {
		parts = append(parts, e.String())
	}
	return strings.Join(parts, ",")
}

func (hp hostPort) String() string {
	if hp.port != "" {
		return net.JoinHostPort(hp.host, hp.port)
	}
	if strings.Contains(hp.host, ":") {
		return "[" + hp.host + "]"
	}
	return hp.host
}

// admits reports whether a request whose Host header is host may reach the
// server.
func (h Hosts) admits(host string) bool {
	hp, err := parseHostPort(host)
	if err != nil {
		// A Host that is not host or host:port names no host on the list.
		return false
	}
	if slices.Contains(loopback, hp.host) {
		return true
	}
	return slices.ContainsFunc(h.entries, func(e hostPort) bool {
		return e.host == hp.host && (e.port == "" || e.port == hp.port)
	})
}

// parseHostPort splits s, a Host header or an entry of OUTRIDER_HOSTS, into
// its host and port, and normalizes both.
func parseHostPort(s string) (hostPort, error) {
	if rest, ok := strings.CutPrefix(s, "["); ok {
		return parseBracketed(rest)
	}
	host, port, hasPort := strings.Cut(s, ":")
	if host == "" || strings.Trim(host, nameChars) != "" {
		return hostPort{}, errNotHostPort
	}
	hp := hostPort{host: strings.ToLower(host)}
	if hasPort {
		p, err := parsePort(port)
		if err != nil {
			return hostPort{}, err
		}
		hp.port = p
	}
	return hp, nil
}

// parseBracketed reads rest, what follows the opening bracket of an IPv6 host
// with an optional port.
func parseBracketed(rest string) (hostPort, error) {
	inner, after, ok := strings.Cut(rest, "]")
	if !ok {
		return hostPort{}, errNotHostPort
	}
	addr, err := netip.ParseAddr(inner)
	if err != nil || !addr.Is6() {
		return hostPort{}, errNotHostPort
	}
	hp := hostPort{host: addr.String()}
	if after == "" {
		return hp, nil
	}
	port, ok := strings.CutPrefix(after, ":")
	if !ok {
		return hostPort{}, errNotHostPort
	}
	hp.port, err = parsePort(port)
	if err != nil {
		return hostPort{}, err
	}
	return hp, nil
}

// parsePort reads s, a port from 1 to 65535 in decimal digits alone, and
// spells it without leading zeros, as a browser does.
func parsePort(s string) (string, error) {
	n, err := strconv.ParseUint(s, 10, 16)
	if err != nil || n == 0 {
		return "", fmt.Errorf("port %q is not a number from 1 to 65535", s)
	}
	return strconv.FormatUint(n, 10), nil
}

// Middleware passes a request on to next only when it gets through these
// checks, in this order:
//
//   - Its Host must be loopback (127.0.0.1, localhost or [::1], on any port
//     or none) or match an entry of allowed, as ParseHosts describes.
//     Otherwise 403.
//   - A write, any method but GET, HEAD and OPTIONS on any path, must not be
//     cross-site by Fetch Metadata: its Sec-Fetch-Site must be same-origin,
//     none (the owner opened it), or absent. Otherwise 403.
//   - A write other than DELETE, which carries no body, must have a
//     Content-Type of application/json, parameters such as charset aside.
//     Otherwise 415.
//
// The write rules never look at the path. Only the API takes writes, and a
// guard that picked out API paths itself could read an escaped path
// differently from the router behind it. A refusal answers with its status
// text alone, and is logged once at debug level
// through the default logger, so a page that sends a flood of refused
// requests cannot flood the log at the default level. The line holds the
// method, the path and the reason, and the Host header only when the Host was
// refused. No other header is logged.
//
// The handler is safe for concurrent use when next is.
func Middleware(allowed Hosts, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		code, reason := refusal(allowed, r)
		if code == 0 {
			next.ServeHTTP(w, r)
			return
		}
		attrs := []slog.Attr{
			slog.String("method", r.Method),
			slog.String("path", r.URL.Path),
			slog.String("reason", reason),
		}
		if reason == reasonHost {
			attrs = append(attrs, slog.String("host", r.Host))
		}
		slog.LogAttrs(r.Context(), slog.LevelDebug, "request refused", attrs...)
		http.Error(w, http.StatusText(code), code)
	})
}

// refusal is the status and reason the guard refuses r with, or 0 and "" when
// r gets through.
func refusal(allowed Hosts, r *http.Request) (int, string) {
	if !allowed.admits(r.Host) {
		return http.StatusForbidden, reasonHost
	}
	if !isWrite(r.Method) {
		return 0, ""
	}
	switch r.Header.Get("Sec-Fetch-Site") {
	case "", "same-origin", "none":
	default:
		return http.StatusForbidden, reasonCrossSite
	}
	if r.Method != http.MethodDelete && !isJSON(r.Header.Get("Content-Type")) {
		return http.StatusUnsupportedMediaType, reasonNotJSON
	}
	return 0, ""
}

// isWrite reports whether method may change state: any method but GET, HEAD
// and OPTIONS, so a method nobody listed counts as one.
func isWrite(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return false
	}
	return true
}

// isJSON reports whether contentType is application/json, with or without
// parameters.
func isJSON(contentType string) bool {
	mediaType, _, err := mime.ParseMediaType(contentType)
	return err == nil && mediaType == "application/json"
}
