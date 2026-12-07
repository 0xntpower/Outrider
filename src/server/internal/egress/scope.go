// Package egress decides what the scanners may reach. outrider-egress is
// their only way out, and this package holds what it decides by: the scope
// file the server writes for the current scan, the policy that admits a
// destination, and the log of the destinations egress refused, one file per
// scan, which the server reads. Proxy, the forward proxy itself, is what
// outrider-egress runs, with the probes of a scan's start URLs that the server
// asks for through ProbeFile, and ClassifyBlock judges their answers.
//
// The types other than Proxy are plain values with no synchronization. File
// functions take no context, since the os package cannot cancel them.
package egress

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"outrider/internal/finding"
)

// Reasons a destination goes into a scan's refusal log, as logged and stored.
// Each but ReasonUnreachable is a refusal. ReasonUnreachable is a start URL's
// host and port (Scope.Targets) egress could not connect to, which always
// cuts the scan's coverage, since the host is the site's own.
const (
	ReasonNoScan      = "no scan running"
	ReasonOutOfScope  = "host out of scope"
	ReasonPort        = "port not allowed"
	ReasonPlainHTTP   = "plain http refused in a session scan"
	ReasonPrivate     = "not a public address"
	ReasonResolve     = "cannot resolve"
	ReasonUnreachable = "unreachable"
	ReasonNoIsolation = "tor scope without an isolation nonce"
	ReasonTorScope    = "tor scope in the direct egress"
)

// OOBDomains are the out-of-band interaction servers nuclei uses: the
// default server list of the interactsh client it is built with
// (client.DefaultOptions.ServerURL in interactsh 1.3.1, under nuclei 3.11.1).
// nuclei's -h prints the list as the default of -iserver, which is where a
// newer nuclei's list shows. A scope with AllowOOB admits each of them and
// every name under it.
var OOBDomains = []string{"oast.pro", "oast.live", "oast.site", "oast.online", "oast.fun", "oast.me"}

// maxScopeSize caps a read of the scope file.
const maxScopeSize = 1 << 20

// Scope is what the current scan may reach through egress. The server writes
// it with WriteScope when a scan starts and removes it with ClearScope when
// the scan ends. Egress reads it with ReadScope, and no scope file means no
// scan, so egress refuses everything.
//
// A Scope is a plain value. Admits only reads it, so concurrent calls are
// safe while nothing modifies it.
type Scope struct {
	// ScanID is the scan the scope belongs to. It names the scan's refusal
	// log.
	ScanID int64 `json:"scan_id"`
	// Hosts are the host names and IP literals of the scan's start URLs,
	// normalized as finding.NormalizeHost spells them.
	Hosts []string `json:"hosts"`
	// Ports are the only ports egress admits for the scan. None is built in:
	// the server lists 80 and 443 itself, and leaves 80 out of a session
	// scan.
	Ports []int `json:"ports"`
	// AllowOOB admits the OOBDomains. Only attack scans set it.
	AllowOOB bool `json:"allow_oob"`
	// HTTPSOnly refuses plain HTTP, so a session scan never sends its
	// session in the clear.
	HTTPSOnly bool `json:"https_only"`
	// Targets are the host and port of each start URL, as net.JoinHostPort
	// writes them, with the scheme's port where the URL names none. Ports
	// admits more than these, 80 and 443 on every host, and only a target
	// egress cannot connect to goes into the scan's refusal log as
	// unreachable: nothing serving another admitted port cuts the site's
	// coverage.
	Targets []string `json:"targets"`
	// Isolation is a Tor scope's random nonce, which the Tor egress sends as
	// the SOCKS user name. A direct scope leaves it empty.
	Isolation string `json:"isolation,omitempty"`
}

// Admits reports whether egress may connect to host on port for this scope,
// and when it may not, the Reason constant that says why. host is the host as
// a CONNECT or an absolute URL gives it, without the port or an IPv6
// literal's brackets, as net.SplitHostPort and url.URL.Hostname return it.
// It matches a scope host exactly, after finding.NormalizeHost on both sides,
// so a subdomain of a scope host is out of scope. An IP literal matches only
// the same literal.
// plainHTTP is true for a plain HTTP request and false for a CONNECT tunnel.
//
// Admits does not resolve host. Refusing an address that is not public is the
// proxy's job, with IsPublic.
func (s Scope) Admits(host string, port int, plainHTTP bool) (bool, string) {
	host = finding.NormalizeHost(host)
	inScope := slices.ContainsFunc(s.Hosts, func(h string) bool { return finding.NormalizeHost(h) == host })
	if !inScope && (!s.AllowOOB || !isOOB(host)) {
		return false, ReasonOutOfScope
	}
	if !slices.Contains(s.Ports, port) {
		return false, ReasonPort
	}
	if plainHTTP && s.HTTPSOnly {
		return false, ReasonPlainHTTP
	}
	return true, ""
}

// isOOB reports whether host, normalized, is one of the OOBDomains or a name
// under one.
func isOOB(host string) bool {
	return slices.ContainsFunc(OOBDomains, func(d string) bool {
		return host == d || strings.HasSuffix(host, "."+d)
	})
}

// WriteScope writes s to the file at path through a temporary file in the
// same directory and a rename, so egress never reads half a scope.
func WriteScope(path string, s Scope) error {
	b, err := json.Marshal(s)
	if err != nil {
		return fmt.Errorf("encode scope: %w", err)
	}
	err = inDir(filepath.Dir(path), func(r *os.Root) error {
		return writeFile(r, filepath.Base(path), b)
	})
	if err != nil {
		return fmt.Errorf("write scope file %s: %w", path, err)
	}
	return nil
}

// ReadScope reads the scope file at path. ok is false when there is none,
// which means no scan is running. A file over 1 MiB is an error.
func ReadScope(path string) (s Scope, ok bool, err error) {
	var b []byte
	err = inDir(filepath.Dir(path), func(r *os.Root) (err error) {
		b, ok, err = readCapped(r, filepath.Base(path), maxScopeSize)
		return err
	})
	if err != nil {
		return Scope{}, false, fmt.Errorf("read scope file %s: %w", path, err)
	}
	if !ok {
		return Scope{}, false, nil
	}
	if err := json.Unmarshal(b, &s); err != nil {
		return Scope{}, false, fmt.Errorf("decode scope file %s: %w", path, err)
	}
	return s, true, nil
}

// ClearScope removes the scope file at path, so egress refuses everything. A
// missing file is no error.
func ClearScope(path string) error {
	err := inDir(filepath.Dir(path), func(r *os.Root) error {
		if err := r.Remove(filepath.Base(path)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("clear scope file %s: %w", path, err)
	}
	return nil
}
