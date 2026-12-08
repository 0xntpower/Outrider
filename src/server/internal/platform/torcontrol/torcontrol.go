// Package torcontrol is the client of Tor's control port, over the Unix
// socket Tor shares with the server and authenticated with Tor's cookie file.
// It speaks only the three commands the server needs, AUTHENTICATE, GETINFO
// and SIGNAL, by the control-spec (https://spec.torproject.org/control-spec/).
package torcontrol

import (
	"bufio"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Exit is the last hop of a circuit, as the scan view lists it.
type Exit struct {
	Fingerprint string `json:"fingerprint"` // 40 uppercase hex digits
	Nickname    string `json:"nickname"`
	Address     string `json:"address"`
}

// Client talks to Tor's control socket. Each call opens its own connection,
// authenticates with the cookie, sends its command and closes, all within
// Timeout, so a Client is safe for concurrent use. A Timeout that is not
// positive fails every call before it reaches Tor. Socket is the socket's
// path and Cookie the path of Tor's cookie file, which each call reads anew
// because Tor writes a new cookie every time it starts. The cookie is a
// secret: it reaches nothing but the socket, never an error. No error quotes
// a line of circuit-status either, since each carries the isolation of the
// scan its circuit serves.
type Client struct {
	Socket  string
	Cookie  string
	Timeout time.Duration // 5 s in production
}

// Ready reports whether Tor can carry a scan: GETINFO status/bootstrap-phase
// says PROGRESS=100, and GETINFO network-liveness says up, Tor's own view
// that its network works. A Tor that loses its network stays at 100, and
// reads down once a circuit it counts times out with no cell received since
// the circuit began. A liveness that is neither up nor down, or a Tor that
// does not know the key, is an error.
func (c Client) Ready(ctx context.Context) (bool, error) {
	cn, err := c.open(ctx)
	if err != nil {
		return false, err
	}
	defer cn.Close()
	phase, err := cn.getinfo("status/bootstrap-phase")
	if err != nil {
		return false, err
	}
	progress, err := bootstrapProgress(phase)
	if err != nil || progress != 100 {
		return false, err
	}
	switch live, err := cn.getinfo("network-liveness"); {
	case err != nil:
		return false, err
	case live == "up":
		return true, nil
	case live == "down":
		return false, nil
	default:
		return false, fmt.Errorf("network-liveness %q is neither up nor down", live)
	}
}

// NewIdentity sends SIGNAL NEWNYM.
func (c Client) NewIdentity(ctx context.Context) error {
	cn, err := c.open(ctx)
	if err != nil {
		return err
	}
	defer cn.Close()
	if _, err := cn.command("SIGNAL NEWNYM"); err != nil {
		return fmt.Errorf("signal newnym: %w", err)
	}
	return nil
}

// Exits returns the last hop of each BUILT circuit in GETINFO circuit-status
// whose SOCKS_USERNAME is isolation, each once, with its address from
// GETINFO ns/id/<fingerprint>. An exit that has left the consensus since its
// circuit was built has no router status, and keeps an empty address.
// isolation must be printable ASCII, as the egress's nonces are: Tor writes
// any other byte of a SOCKS_USERNAME as a C escape, which Exits does not
// decode, so no circuit would match.
func (c Client) Exits(ctx context.Context, isolation string) ([]Exit, error) {
	cn, err := c.open(ctx)
	if err != nil {
		return nil, err
	}
	defer cn.Close()
	status, err := cn.getinfo("circuit-status")
	if err != nil {
		return nil, err
	}
	exits, err := isolatedExits(status, isolation)
	if err != nil {
		return nil, err
	}
	for i := range exits {
		if exits[i].Address, err = cn.address(exits[i].Fingerprint); err != nil {
			return nil, err
		}
	}
	return exits, nil
}

// conn is one authenticated control connection, whose deadline bounds every
// read and write on it.
type conn struct {
	net.Conn
	lines *bufio.Scanner
}

// open dials the socket and authenticates, with the connection's deadline at
// the earlier of ctx's and Timeout from now.
func (c Client) open(ctx context.Context) (*conn, error) {
	if c.Timeout <= 0 {
		return nil, fmt.Errorf("tor control client: Timeout is %v, and must be positive", c.Timeout)
	}
	cookie, err := os.ReadFile(c.Cookie)
	if err != nil {
		return nil, fmt.Errorf("read tor's control cookie: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()
	var d net.Dialer
	nc, err := d.DialContext(ctx, "unix", c.Socket)
	if err != nil {
		return nil, fmt.Errorf("dial tor's control socket: %w", err)
	}
	deadline, _ := ctx.Deadline() // WithTimeout always sets one
	if err := nc.SetDeadline(deadline); err != nil {
		return nil, errors.Join(fmt.Errorf("set the control connection's deadline: %w", err), nc.Close())
	}
	cn := &conn{Conn: nc, lines: bufio.NewScanner(nc)}
	// The error names the command, never the line, which carries the cookie.
	if _, err := cn.command("AUTHENTICATE " + hex.EncodeToString(cookie)); err != nil {
		return nil, errors.Join(fmt.Errorf("tor control authentication: %w", err), nc.Close())
	}
	return cn, nil
}

// errUnterminated is a reply line that ends inside a quoted string.
var errUnterminated = errors.New("the line ends inside a quoted string")

// replyLine is one line of a reply. A data line ("250+") carries the data
// block that follows it, the dot-stuffing of its lines undone.
type replyLine struct {
	text string
	data string
}

// replyError is a reply whose status is not 250.
type replyError struct {
	code string
	text string
}

func (e *replyError) Error() string { return "tor answered " + e.code + " " + e.text }

// command sends line and reads Tor's reply, which fails unless its status is
// 250. A malformed line is named by its first four bytes alone, the status
// code and separator, since the rest may be a circuit's.
func (cn *conn) command(line string) ([]replyLine, error) {
	if _, err := io.WriteString(cn, line+"\r\n"); err != nil {
		return nil, fmt.Errorf("send the command: %w", err)
	}
	var lines []replyLine
	for {
		raw, err := cn.line()
		if err != nil {
			return nil, err
		}
		if len(raw) < 4 || strings.Trim(raw[:3], "0123456789") != "" {
			return nil, fmt.Errorf("malformed reply line starting %q", raw[:min(len(raw), 4)])
		}
		code, text := raw[:3], raw[4:]
		switch raw[3] {
		case '-':
			lines = append(lines, replyLine{text: text})
		case '+':
			data, err := cn.data()
			if err != nil {
				return nil, err
			}
			lines = append(lines, replyLine{text: text, data: data})
		case ' ':
			if code != "250" {
				return nil, &replyError{code: code, text: text}
			}
			return append(lines, replyLine{text: text}), nil
		default:
			return nil, fmt.Errorf("malformed reply line starting %q", raw[:4])
		}
	}
}

// line reads one line of a reply, without its CRLF.
func (cn *conn) line() (string, error) {
	if cn.lines.Scan() {
		return cn.lines.Text(), nil
	}
	if err := cn.lines.Err(); err != nil {
		return "", fmt.Errorf("read the reply: %w", err)
	}
	return "", fmt.Errorf("read the reply: %w", io.ErrUnexpectedEOF)
}

// data reads a data block up to its "." line. A line that starts with a
// period was sent with one more.
func (cn *conn) data() (string, error) {
	var b strings.Builder
	for {
		line, err := cn.line()
		if err != nil {
			return "", err
		}
		if line == "." {
			return b.String(), nil
		}
		b.WriteString(strings.TrimPrefix(line, "."))
		b.WriteByte('\n')
	}
}

// getinfo returns the value of key: the text after "key=" when it fits on its
// line, or the data block when it spans lines.
func (cn *conn) getinfo(key string) (string, error) {
	lines, err := cn.command("GETINFO " + key)
	if err != nil {
		return "", fmt.Errorf("getinfo %s: %w", key, err)
	}
	for _, l := range lines {
		if value, ok := strings.CutPrefix(l.text, key+"="); ok {
			if l.data != "" {
				return l.data, nil
			}
			return value, nil
		}
	}
	return "", fmt.Errorf("getinfo %s: the reply holds no value for it", key)
}

// address returns the IPv4 address in the r line of fingerprint's router
// status, "r" nickname identity digest publication-date publication-time IP
// ORPort DirPort by the dir-spec, or "" when Tor has no router status for it.
func (cn *conn) address(fingerprint string) (string, error) {
	status, err := cn.getinfo("ns/id/" + fingerprint)
	if rerr, ok := errors.AsType[*replyError](err); ok && rerr.code == "552" {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	for line := range strings.Lines(status) {
		fields := strings.Fields(line)
		if len(fields) < 9 || fields[0] != "r" {
			continue
		}
		addr, err := netip.ParseAddr(fields[6])
		if err != nil || !addr.Is4() {
			return "", fmt.Errorf("router status of %s: r line address %q is not an IPv4 address", fingerprint, fields[6])
		}
		return addr.String(), nil
	}
	return "", fmt.Errorf("router status of %s has no r line", fingerprint)
}

// isolatedExits reads circuit-status, one circuit a line as
// "CircuitID CircStatus Path [keyword=value ...]", and returns the last hop of
// each BUILT circuit whose SOCKS_USERNAME is isolation, each once, in the
// order they first appear. A line it cannot split is named by its number.
func isolatedExits(status, isolation string) ([]Exit, error) {
	var exits []Exit
	seen := map[string]bool{}
	n := 0
	for line := range strings.Lines(status) {
		n++
		fields, err := splitFields(strings.TrimSuffix(line, "\n"))
		if err != nil {
			return nil, fmt.Errorf("circuit-status line %d: %w", n, err)
		}
		if len(fields) < 3 || fields[1] != "BUILT" || !slices.Contains(fields[3:], "SOCKS_USERNAME="+isolation) {
			continue
		}
		exit, err := lastHop(fields[2])
		if err != nil {
			return nil, fmt.Errorf("circuit %s: %w", fields[0], err)
		}
		if !seen[exit.Fingerprint] {
			seen[exit.Fingerprint] = true
			exits = append(exits, exit)
		}
	}
	return exits, nil
}

// lastHop reads the last LongName of a circuit's path,
// "$" Fingerprint ["~" Nickname] by the control-spec.
func lastHop(path string) (Exit, error) {
	name := path[strings.LastIndexByte(path, ',')+1:]
	fingerprint, nickname, _ := strings.Cut(strings.TrimPrefix(name, "$"), "~")
	if !strings.HasPrefix(name, "$") || len(fingerprint) != 40 {
		return Exit{}, fmt.Errorf("last hop %q is not a $fingerprint", name)
	}
	if _, err := hex.DecodeString(fingerprint); err != nil {
		return Exit{}, fmt.Errorf("last hop %q is not a $fingerprint: %w", name, err)
	}
	return Exit{Fingerprint: strings.ToUpper(fingerprint), Nickname: nickname}, nil
}

// bootstrapProgress reads PROGRESS from a bootstrap phase such as
// NOTICE BOOTSTRAP PROGRESS=100 TAG=done SUMMARY="Done".
func bootstrapProgress(phase string) (int, error) {
	fields, err := splitFields(phase)
	if err != nil {
		return 0, fmt.Errorf("bootstrap phase %q: %w", phase, err)
	}
	for _, f := range fields {
		if value, ok := strings.CutPrefix(f, "PROGRESS="); ok {
			progress, err := strconv.Atoi(value)
			if err != nil {
				return 0, fmt.Errorf("bootstrap phase %q: %w", phase, err)
			}
			return progress, nil
		}
	}
	return 0, fmt.Errorf("bootstrap phase %q has no PROGRESS", phase)
}

// splitFields splits a reply line at the spaces outside quoted strings and
// unquotes those strings, in which, by the control-spec, a backslash escapes
// the character after it. KEY="a b" becomes the one field KEY=a b. Its error
// does not quote the line, which the caller names.
func splitFields(line string) ([]string, error) {
	var (
		fields          []string
		field           strings.Builder
		inField, quoted bool
	)
	for i := 0; i < len(line); i++ {
		ch := line[i]
		switch {
		case quoted && ch == '\\':
			i++
			if i == len(line) {
				return nil, errUnterminated
			}
			field.WriteByte(line[i])
		case ch == '"':
			quoted = !quoted
			inField = true
		case ch == ' ' && !quoted:
			if inField {
				fields = append(fields, field.String())
				field.Reset()
				inField = false
			}
		default:
			field.WriteByte(ch)
			inField = true
		}
	}
	if quoted {
		return nil, errUnterminated
	}
	if inField {
		fields = append(fields, field.String())
	}
	return fields, nil
}
