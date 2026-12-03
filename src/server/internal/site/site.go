// Package site keeps the sites the owner scans. A site is a name and the
// start URLs a scan of it begins from, and the hosts of those URLs are its
// scope: a scan reaches them and nothing else. Store keeps the sites in the
// sites and site_urls tables, and Routes serves them under /api/v1/sites.
//
// ParseURL is the one gate a start URL passes on its way in, so every URL a
// site holds is one each scanner's job takes.
//
// Site and ValidationError are plain values with no synchronization. Store
// states its own contract.
package site

import (
	"errors"
	"maps"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"outrider/internal/finding"
)

// Site is a saved site. URLs are its start URLs in the order the owner gave
// them, each in ParseURL's form, and Hosts their hosts as Hosts returns them.
type Site struct {
	ID        int64     `json:"id"`
	Name      string    `json:"name"`
	URLs      []string  `json:"urls"`
	Hosts     []string  `json:"hosts"`
	CreatedAt time.Time `json:"created_at"`
}

const (
	maxNameRunes = 100
	maxURLs      = 20
	// maxHostLen is the longest DNS name, in its dotted text form.
	maxHostLen = 253
)

// defaultPorts are the ports a URL's scheme implies, which ParseURL drops.
var defaultPorts = map[string]string{"http": "80", "https": "443"}

// dnsName is a host name of letters, digits and inner hyphens, in lowercase
// as finding.NormalizeHost leaves it, with labels of 1 to 63 characters.
var dnsName = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// ParseURL checks a start URL as the owner entered it and returns its
// normalized form. Space around it is ignored. It must be an http or https
// URL with a host and nothing else in its authority, and no fragment. The
// host is a DNS name of ASCII letters, digits and hyphens, or an IP address
// without a zone. A host outside ASCII is refused with a message that asks
// for its xn-- form, since the scanners and egress compare hosts as ASCII.
// The port, when there is one, is a number from 1 to 65535.
//
// The normalized form has the host as finding.NormalizeHost spells it (an IP
// address in its canonical form), no port where the scheme implies it, the
// path / where there was none and escaped as url.URL escapes it, and each
// byte of the query that RFC 3986 does not allow there percent-encoded.
// ParseURL of a normalized URL returns it unchanged. The error is a short
// message fit to show the owner.
func ParseURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	switch {
	case raw == "":
		return "", errors.New("the URL is empty")
	case strings.Contains(raw, "#"):
		return "", errors.New("the URL has a fragment, remove the # and what follows it")
	}
	u, err := url.Parse(raw)
	if err != nil {
		// The parser's message quotes its own internals. The owner needs only
		// to know this URL is the one to fix.
		return "", errors.New("the URL is not a valid URL")
	}
	switch {
	case u.Scheme != "http" && u.Scheme != "https":
		return "", errors.New("the URL does not start with http:// or https://")
	case u.Host == "":
		return "", errors.New("the URL has no host")
	case u.User != nil:
		return "", errors.New("the URL holds a user name or password, which a scan cannot use")
	}
	host, err := parseHost(u.Hostname())
	if err != nil {
		return "", err
	}
	port, err := parsePort(u.Port(), u.Scheme)
	if err != nil {
		return "", err
	}
	u.Host = joinHostPort(host, port)
	if u.Path == "" {
		u.Path = "/"
	}
	u.RawQuery = escapeQuery(u.RawQuery)
	return u.String(), nil
}

// queryChars are the characters RFC 3986 allows in a query besides letters,
// digits and %XX escapes.
const queryChars = "-._~!$&'()*+,;=:@/?"

// escapeQuery percent-encodes each byte of q that RFC 3986 does not allow in
// a query, such as a space, a brace or a byte of a non-ASCII character, and a
// % that starts no escape. url.Parse keeps a query as it came, and the
// scanners hand their URLs to tools with parsers of their own, where a strict
// one, such as Java's java.net.URI, refuses those bytes raw. The site reading
// the query decodes the same characters it would have read before.
func escapeQuery(q string) string {
	const hexDigits = "0123456789ABCDEF"
	var b strings.Builder
	for i := range len(q) {
		c := q[i]
		switch {
		case isAlnum(c), strings.IndexByte(queryChars, c) >= 0,
			c == '%' && i+2 < len(q) && isHex(q[i+1]) && isHex(q[i+2]):
			b.WriteByte(c)
		default:
			b.WriteByte('%')
			b.WriteByte(hexDigits[c>>4])
			b.WriteByte(hexDigits[c&0xf])
		}
	}
	return b.String()
}

func isAlnum(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9'
}

func isHex(c byte) bool {
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F'
}

// parseHost checks host, a URL's host without its port or brackets, and
// returns it normalized.
func parseHost(host string) (string, error) {
	for i := range len(host) {
		if host[i] >= utf8.RuneSelf {
			return "", errors.New("the host has characters outside ASCII, enter it in its xn-- form")
		}
	}
	host = finding.NormalizeHost(host)
	if addr, err := netip.ParseAddr(host); err == nil {
		if addr.Zone() != "" {
			return "", errors.New("the host is an IPv6 address with a zone, which a scan cannot reach")
		}
		return addr.String(), nil
	}
	if len(host) > maxHostLen || !dnsName.MatchString(host) {
		return "", errors.New("the host is not a DNS name or an IP address")
	}
	return host, nil
}

// parsePort checks port, a URL's port or empty, and returns it without
// leading zeros, or empty when there is none or scheme implies it.
func parsePort(port, scheme string) (string, error) {
	if port == "" {
		return "", nil
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 {
		return "", errors.New("the port is not a number from 1 to 65535")
	}
	port = strconv.FormatUint(n, 10)
	if port == defaultPorts[scheme] {
		return "", nil
	}
	return port, nil
}

// joinHostPort is a URL's host part: host with port when there is one, and an
// IPv6 address in brackets.
func joinHostPort(host, port string) string {
	switch {
	case port != "":
		return net.JoinHostPort(host, port)
	case strings.Contains(host, ":"):
		return "[" + host + "]"
	}
	return host
}

// Hosts returns the hosts of urls, URLs in ParseURL's form: host names and IP
// addresses without ports or brackets, as finding.NormalizeHost spells them,
// sorted and each once. That is the form egress's Scope.Hosts and the
// scans.hosts column hold. A URL's port stays in the URL.
func Hosts(urls []string) []string {
	hosts := make([]string, 0, len(urls))
	for _, raw := range urls {
		u, err := url.Parse(raw)
		if err != nil {
			// A URL in ParseURL's form always parses, and one that does not
			// names no host.
			continue
		}
		hosts = append(hosts, finding.NormalizeHost(u.Hostname()))
	}
	slices.Sort(hosts)
	return slices.Compact(hosts)
}

// ValidationError is a site Store refused before writing anything. Fields
// maps each bad field to what is wrong with it: name, urls for the list as a
// whole, or urls[i] for one URL, where i is its index in the list as the
// owner gave it, duplicates included.
type ValidationError struct {
	Fields map[string]string
}

// Error names every bad field with its message, in the fields' sorted order.
func (e *ValidationError) Error() string {
	var b strings.Builder
	b.WriteString("invalid site")
	for _, k := range slices.Sorted(maps.Keys(e.Fields)) {
		b.WriteString(", " + k + ": " + e.Fields[k])
	}
	return b.String()
}

// validate checks a site as the owner entered it. It returns the name with
// the space around it trimmed and the URLs in ParseURL's form, in the given
// order with later duplicates dropped, or a *ValidationError naming every bad
// field.
func validate(name string, urls []string) (string, []string, error) {
	fields := make(map[string]string)
	name = strings.TrimSpace(name)
	if msg := checkName(name); msg != "" {
		fields["name"] = msg
	}
	clean := make([]string, 0, len(urls))
	switch {
	case len(urls) == 0:
		fields["urls"] = "the site has no URL, add at least one"
	case len(urls) > maxURLs:
		fields["urls"] = "the site has more than " + strconv.Itoa(maxURLs) + " URLs"
	default:
		for i, raw := range urls {
			u, err := ParseURL(raw)
			if err != nil {
				fields["urls["+strconv.Itoa(i)+"]"] = err.Error()
				continue
			}
			if !slices.Contains(clean, u) {
				clean = append(clean, u)
			}
		}
	}
	if len(fields) > 0 {
		return "", nil, &ValidationError{Fields: fields}
	}
	return name, clean, nil
}

// checkName returns what is wrong with name, trimmed already, or "" when
// nothing is. A name is 1 to 100 characters, counted in runes, with no
// control character.
func checkName(name string) string {
	switch {
	case name == "":
		return "the name is empty"
	case utf8.RuneCountInString(name) > maxNameRunes:
		return "the name is longer than " + strconv.Itoa(maxNameRunes) + " characters"
	case strings.ContainsFunc(name, unicode.IsControl):
		return "the name holds a control character, such as a line break"
	}
	return ""
}
