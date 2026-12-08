package torcontrol_test

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"outrider/internal/platform/torcontrol"
)

// nonce is the isolation of the scan in testdata/circuit-status.txt.
const nonce = "5b0e9c1f7d2a4e68"

// The exits of the scan's two BUILT circuits in testdata/circuit-status.txt.
const (
	charlie = "A1B2C3D4E5F60718293A4B5C6D7E8F9012345678"
	echo    = "3C4D5E6F708192A3B4C5D6E7F8091A2B3C4D5E6F"
)

// calls makes each Client call, for the tests that hold every one of them to
// the same rule.
var calls = map[string]func(context.Context, torcontrol.Client) error{
	"Ready": func(ctx context.Context, c torcontrol.Client) error {
		_, err := c.Ready(ctx)
		return err
	},
	"NewIdentity": func(ctx context.Context, c torcontrol.Client) error {
		return c.NewIdentity(ctx)
	},
	"Exits": func(ctx context.Context, c torcontrol.Client) error {
		_, err := c.Exits(ctx, nonce)
		return err
	},
}

// hangUp, at the end of an answer, makes the fake close the connection once
// it has written the rest, as a Tor that stops mid-reply does.
const hangUp = "\x00hang up"

// fakeTor is a control socket that answers by the control-spec's reply
// format. A connection authenticates first, with AUTHENTICATE and the cookie
// in hex as CookieAuthentication asks, and is answered 515 and closed
// otherwise. Each later command gets its answer from answers, or 510. An
// empty answer is none at all, so the client waits, and one that ends in
// hangUp closes the connection.
type fakeTor struct {
	auth    string
	answers map[string]string

	mu    sync.Mutex
	seen  []string
	conns []net.Conn
}

// startFakeTor serves answers on a control socket in a fresh directory, and
// returns a Client for it with the right cookie. The test's end closes every
// connection, so a client still waiting on one ends too.
func startFakeTor(t *testing.T, answers map[string]string) (*fakeTor, torcontrol.Client) {
	t.Helper()
	dir := t.TempDir()
	client := torcontrol.Client{
		Socket:  filepath.Join(dir, "control.sock"),
		Cookie:  filepath.Join(dir, "control.authcookie"),
		Timeout: 5 * time.Second,
	}
	cookie := writeCookie(t, client.Cookie)
	f := &fakeTor{auth: "AUTHENTICATE " + hex.EncodeToString(cookie), answers: answers}
	l, err := net.Listen("unix", client.Socket)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			f.mu.Lock()
			f.conns = append(f.conns, c)
			f.mu.Unlock()
			wg.Go(func() { f.serve(c) })
		}
	})
	t.Cleanup(func() {
		l.Close()
		f.mu.Lock()
		for _, c := range f.conns {
			c.Close()
		}
		f.mu.Unlock()
		wg.Wait()
	})
	return f, client
}

func (f *fakeTor) serve(c net.Conn) {
	defer c.Close()
	lines := bufio.NewScanner(c)
	if !lines.Scan() {
		return
	}
	if lines.Text() != f.auth {
		io.WriteString(c, "515 Bad authentication\r\n")
		return
	}
	io.WriteString(c, "250 OK\r\n")
	for lines.Scan() {
		command := lines.Text()
		f.mu.Lock()
		f.seen = append(f.seen, command)
		f.mu.Unlock()
		answer, ok := f.answers[command]
		if !ok {
			answer = "510 Unrecognized command \"" + command + "\"\r\n"
		}
		answer, closing := strings.CutSuffix(answer, hangUp)
		io.WriteString(c, answer)
		if closing {
			return
		}
	}
}

// commands is every command f got after an authentication.
func (f *fakeTor) commands() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.seen)
}

// writeCookie writes a fresh random cookie of Tor's 32 bytes to path.
func writeCookie(t *testing.T, path string) []byte {
	t.Helper()
	cookie := make([]byte, 32)
	rand.Read(cookie)
	if err := os.WriteFile(path, cookie, 0o600); err != nil {
		t.Fatal(err)
	}
	return cookie
}

// getinfo is Tor's answer to GETINFO key: "250-key=value" for a value on one
// line, or "250+key=" and the value as a data block that ends in a "." line,
// with each line that starts with a period given another.
func getinfo(key, value string) string {
	value = strings.TrimSuffix(value, "\n")
	if !strings.Contains(value, "\n") {
		return "250-" + key + "=" + value + "\r\n250 OK\r\n"
	}
	var b strings.Builder
	b.WriteString("250+" + key + "=\r\n")
	for line := range strings.SplitSeq(value, "\n") {
		if strings.HasPrefix(line, ".") {
			b.WriteString(".")
		}
		b.WriteString(line + "\r\n")
	}
	b.WriteString(".\r\n250 OK\r\n")
	return b.String()
}

// routerStatus is the dir-spec router status Tor gives for ns/id/<fingerprint>.
func routerStatus(t *testing.T, fingerprint, nickname, address string) string {
	t.Helper()
	id, err := hex.DecodeString(fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	return "r " + nickname + " " + base64.RawStdEncoding.EncodeToString(id) +
		" 3q2+7wAAAAAAAAAAAAAAAAAAAAA 2026-12-05 09:12:44 " + address + " 9001 0\n" +
		"s Exit Fast Running Stable Valid\n" +
		"w Bandwidth=4200\n" +
		"p accept 80,443\n"
}

// done is the bootstrap phase of a Tor that has finished bootstrapping.
const done = `NOTICE BOOTSTRAP PROGRESS=100 TAG=done SUMMARY="Done"`

func TestReadyReadsBootstrapPhase(t *testing.T) {
	for _, tc := range []struct {
		phase string
		want  bool
	}{
		{done, true},
		{`NOTICE BOOTSTRAP PROGRESS=85 TAG=ap_conn_done SUMMARY="Connected to a relay to build circuits"`, false},
	} {
		_, client := startFakeTor(t, map[string]string{
			"GETINFO status/bootstrap-phase": getinfo("status/bootstrap-phase", tc.phase),
			"GETINFO network-liveness":       getinfo("network-liveness", "up"),
		})
		ready, err := client.Ready(t.Context())
		if err != nil || ready != tc.want {
			t.Errorf("Ready at %s = %v, %v, want %v", tc.phase, ready, err, tc.want)
		}
	}
}

// 0.3.1 R2: a Tor that loses its network keeps reporting bootstrap 100, so
// Ready also asks for Tor's own view of its network, network-liveness, and is
// not ready while it reads down. A Tor that answers neither up nor down, or
// does not know the key, fails the ask rather than reading as ready.
func TestReadyNeedsTorToSeeItsNetworkLive(t *testing.T) {
	for _, tc := range []struct {
		name, answer string
		want         bool
		wantErr      bool
	}{
		{"up", getinfo("network-liveness", "up"), true, false},
		{"down", getinfo("network-liveness", "down"), false, false},
		{"another value", getinfo("network-liveness", "maybe"), false, true},
		{"an unknown key", "552 Unrecognized key \"network-liveness\"\r\n", false, true},
	} {
		f, client := startFakeTor(t, map[string]string{
			"GETINFO status/bootstrap-phase": getinfo("status/bootstrap-phase", done),
			"GETINFO network-liveness":       tc.answer,
		})
		ready, err := client.Ready(t.Context())
		if ready != tc.want || (err != nil) != tc.wantErr {
			t.Errorf("Ready with network-liveness %s = %v, %v, want %v and an error %v", tc.name, ready, err, tc.want, tc.wantErr)
		}
		if got := f.commands(); !slices.Equal(got, []string{"GETINFO status/bootstrap-phase", "GETINFO network-liveness"}) {
			t.Errorf("Ready with network-liveness %s sent %q, want the bootstrap phase, then the liveness, on one connection", tc.name, got)
		}
	}
}

func TestAuthenticatesWithTheCookie(t *testing.T) {
	_, client := startFakeTor(t, map[string]string{"SIGNAL NEWNYM": "250 OK\r\n"})
	client.Cookie = filepath.Join(t.TempDir(), "control.authcookie")
	wrong := hex.EncodeToString(writeCookie(t, client.Cookie))

	err := client.NewIdentity(t.Context())
	if err == nil || !strings.Contains(err.Error(), "authentication") {
		t.Fatalf("NewIdentity with a wrong cookie = %v, want an error naming authentication", err)
	}
	if strings.Contains(strings.ToLower(err.Error()), wrong) {
		t.Errorf("the error carries the cookie: %v", err)
	}
}

func TestNewIdentitySendsNewnym(t *testing.T) {
	f, client := startFakeTor(t, map[string]string{"SIGNAL NEWNYM": "250 OK\r\n"})
	if err := client.NewIdentity(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := f.commands(); !slices.Equal(got, []string{"SIGNAL NEWNYM"}) {
		t.Errorf("Tor got %q, want SIGNAL NEWNYM", got)
	}
}

func TestExitsParsesCircuitStatus(t *testing.T) {
	status, err := os.ReadFile(filepath.Join("testdata", "circuit-status.txt"))
	if err != nil {
		t.Fatal(err)
	}
	_, client := startFakeTor(t, map[string]string{
		"GETINFO circuit-status":   getinfo("circuit-status", string(status)),
		"GETINFO ns/id/" + charlie: getinfo("ns/id/"+charlie, routerStatus(t, charlie, "ExitCharlie", "198.51.100.23")),
		"GETINFO ns/id/" + echo:    getinfo("ns/id/"+echo, routerStatus(t, echo, "ExitEcho", "203.0.113.41")),
	})

	exits, err := client.Exits(t.Context(), nonce)
	want := []torcontrol.Exit{
		{Fingerprint: charlie, Nickname: "ExitCharlie", Address: "198.51.100.23"},
		{Fingerprint: echo, Nickname: "ExitEcho", Address: "203.0.113.41"},
	}
	if err != nil || !reflect.DeepEqual(exits, want) {
		t.Errorf("Exits = %+v, %v, want %+v", exits, err, want)
	}
}

func TestExitsListsEachExitOnce(t *testing.T) {
	status := "21 BUILT $5F3D2C1B0A9E8D7C6B5A49382716054F3E2D1C0B~GuardAlpha,$0C1D2E3F405162738495A6B7C8D9EAFB0C1D2E3F~MiddleBravo,$" +
		charlie + "~ExitCharlie PURPOSE=GENERAL SOCKS_USERNAME=\"" + nonce + "\" SOCKS_PASSWORD=\"10.235.0.7\"\n" +
		"22 BUILT $5F3D2C1B0A9E8D7C6B5A49382716054F3E2D1C0B~GuardAlpha,$7E6D5C4B3A29180F1E2D3C4B5A69788796A5B4C3~MiddleDelta,$" +
		charlie + "~ExitCharlie PURPOSE=GENERAL SOCKS_USERNAME=\"" + nonce + "\" SOCKS_PASSWORD=\"10.235.0.8\"\n"
	_, client := startFakeTor(t, map[string]string{
		"GETINFO circuit-status":   getinfo("circuit-status", status),
		"GETINFO ns/id/" + charlie: getinfo("ns/id/"+charlie, routerStatus(t, charlie, "ExitCharlie", "198.51.100.23")),
	})

	exits, err := client.Exits(t.Context(), nonce)
	want := []torcontrol.Exit{{Fingerprint: charlie, Nickname: "ExitCharlie", Address: "198.51.100.23"}}
	if err != nil || !reflect.DeepEqual(exits, want) {
		t.Errorf("Exits = %+v, %v, want %+v", exits, err, want)
	}
}

// An exit can leave the consensus while a circuit through it lives on, and
// Tor then answers 552 for its router status. The scan still used it.
func TestExitsKeepsAnExitTheConsensusLacks(t *testing.T) {
	status := "31 BUILT $5F3D2C1B0A9E8D7C6B5A49382716054F3E2D1C0B~GuardAlpha,$0C1D2E3F405162738495A6B7C8D9EAFB0C1D2E3F~MiddleBravo,$" +
		charlie + "~ExitCharlie PURPOSE=GENERAL SOCKS_USERNAME=\"" + nonce + "\" SOCKS_PASSWORD=\"10.235.0.7\""
	_, client := startFakeTor(t, map[string]string{
		"GETINFO circuit-status":   getinfo("circuit-status", status),
		"GETINFO ns/id/" + charlie: "552 Unrecognized key \"ns/id/" + charlie + "\"\r\n",
	})

	exits, err := client.Exits(t.Context(), nonce)
	want := []torcontrol.Exit{{Fingerprint: charlie, Nickname: "ExitCharlie"}}
	if err != nil || !reflect.DeepEqual(exits, want) {
		t.Errorf("Exits = %+v, %v, want %+v", exits, err, want)
	}
}

func TestEveryCallEndsAtItsTimeout(t *testing.T) {
	dir := t.TempDir()
	socket := filepath.Join(dir, "control.sock")
	cookie := filepath.Join(dir, "control.authcookie")
	writeCookie(t, cookie)
	l, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		held []net.Conn
	)
	wg.Go(func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			held = append(held, c)
			mu.Unlock()
		}
	})
	t.Cleanup(func() {
		l.Close()
		wg.Wait()
		for _, c := range held {
			c.Close()
		}
	})

	for name, call := range calls {
		client := torcontrol.Client{Socket: socket, Cookie: cookie}
		wantDeadline(t, name+" at its Timeout", call, client, limit, time.Minute)
		wantDeadline(t, name+" at its context's deadline", call, client, 10*time.Second, limit)
	}
}

// limit is the deadline the timeout tests set, and the least a call that
// hangs must wait.
const limit = 200 * time.Millisecond

// wantDeadline calls call with client under timeout and a context that ends
// after ctxLimit, and fails unless the call ends with a deadline error after
// limit, within 5 s. A call still waiting then is left to the test's end,
// which closes its connection.
func wantDeadline(t *testing.T, what string, call func(context.Context, torcontrol.Client) error, client torcontrol.Client,
	timeout, ctxLimit time.Duration) {
	t.Helper()
	client.Timeout = timeout
	start := time.Now()
	ctx, cancel := context.WithTimeout(t.Context(), ctxLimit)
	defer cancel()
	ended := make(chan error, 1)
	go func() { ended <- call(ctx, client) }()
	select {
	case err := <-ended:
		if elapsed := time.Since(start); !errors.Is(err, os.ErrDeadlineExceeded) || elapsed < limit {
			t.Errorf("%s ended after %v with %v, want a deadline error after %v", what, elapsed, err, limit)
		}
	case <-time.After(5 * time.Second):
		t.Errorf("%s still waits after 5 s, want a deadline error after %v", what, limit)
	}
}

// A Tor that authenticates the client, then never answers its command, holds
// each call no longer than the deadline set before the authentication.
func TestEveryCallEndsAtItsTimeoutAfterAuthenticating(t *testing.T) {
	f, client := startFakeTor(t, map[string]string{
		"GETINFO status/bootstrap-phase": "", "SIGNAL NEWNYM": "", "GETINFO circuit-status": "",
	})
	for name, call := range calls {
		wantDeadline(t, name+" at its Timeout", call, client, limit, time.Minute)
		wantDeadline(t, name+" at its context's deadline", call, client, 10*time.Second, limit)
	}
	if got := f.commands(); len(got) != 2*len(calls) {
		t.Fatalf("Tor got %q, want each call's command twice, each after an authentication", got)
	}
}

// A client without a positive Timeout is refused, with an error that says
// so, before it reaches Tor.
func TestNonPositiveTimeoutIsRefused(t *testing.T) {
	f, client := startFakeTor(t, map[string]string{"SIGNAL NEWNYM": "250 OK\r\n"})
	for _, timeout := range []time.Duration{0, -time.Second} {
		client.Timeout = timeout
		for name, call := range calls {
			err := call(t.Context(), client)
			if err == nil || !strings.Contains(err.Error(), "Timeout is "+timeout.String()+", and must be positive") {
				t.Errorf("%s with Timeout %v = %v, want an error naming the Timeout", name, timeout, err)
			}
		}
	}
	if got := f.commands(); len(got) != 0 {
		t.Fatalf("Tor got %q from a client without a positive Timeout", got)
	}
}

// A data block's lines that start with a period were sent with one more,
// and the reader takes it off, a line that is a period alone included.
func TestDataBlockUndoesDotStuffing(t *testing.T) {
	value := ".leading period\nplain\n..two periods\n.\nlast"
	_, client := startFakeTor(t, map[string]string{"GETINFO some/key": getinfo("some/key", value)})
	got, err := client.GetInfo(t.Context(), "some/key")
	if want := value + "\n"; err != nil || got != want {
		t.Fatalf("GetInfo = %q, %v, want %q", got, err, want)
	}
}

// A Tor that closes the connection in the middle of a reply fails the call
// at once, never with a reply cut short read as whole.
func TestCallsFailWhenTorHangsUpMidReply(t *testing.T) {
	status, err := os.ReadFile(filepath.Join("testdata", "circuit-status.txt"))
	if err != nil {
		t.Fatal(err)
	}
	first, _, _ := strings.Cut(string(status), "\n")
	_, client := startFakeTor(t, map[string]string{
		"GETINFO status/bootstrap-phase": "250-status/bootstrap-phase=NOTICE BOOTSTRAP PROGRESS=100 TAG=done\r\n" + hangUp,
		"SIGNAL NEWNYM":                  hangUp,
		"GETINFO circuit-status":         "250+circuit-status=\r\n" + first + "\r\n" + hangUp,
	})
	for name, call := range calls {
		start := time.Now()
		if err := call(t.Context(), client); !errors.Is(err, io.ErrUnexpectedEOF) || time.Since(start) > time.Second {
			t.Errorf("%s = %v after %v, want an unexpected end of the reply at once", name, err, time.Since(start))
		}
	}
}

func TestReadyRefusesABootstrapPhaseWithoutProgress(t *testing.T) {
	for _, phase := range []string{
		`NOTICE BOOTSTRAP TAG=done SUMMARY="Done"`,
		`NOTICE BOOTSTRAP PROGRESS=done TAG=done SUMMARY="Done"`,
		`NOTICE BOOTSTRAP PROGRESS= TAG=done SUMMARY="Done"`,
		`NOTICE BOOTSTRAP PROGRESS=100 TAG=done SUMMARY="Done`,
	} {
		_, client := startFakeTor(t, map[string]string{
			"GETINFO status/bootstrap-phase": getinfo("status/bootstrap-phase", phase),
		})
		if ready, err := client.Ready(t.Context()); ready || err == nil {
			t.Errorf("Ready at %s = %v, %v, want false and an error", phase, ready, err)
		}
	}
}

// An error about the circuit status never quotes a circuit's line, which
// holds the nonce of the scan it serves.
func TestExitsErrorsCarryNoNonce(t *testing.T) {
	line := "41 BUILT $5F3D2C1B0A9E8D7C6B5A49382716054F3E2D1C0B~GuardAlpha,$" + charlie +
		"~ExitCharlie PURPOSE=GENERAL SOCKS_USERNAME=\"" + nonce + "\" SOCKS_PASSWORD=\"10.235.0.7"
	for name, answer := range map[string]string{
		"an unterminated quoted string": getinfo("circuit-status", line+"\n"+line),
		"a malformed reply line":        "25x-circuit-status=" + line + "\"\r\n250 OK\r\n",
	} {
		_, client := startFakeTor(t, map[string]string{"GETINFO circuit-status": answer})
		_, err := client.Exits(t.Context(), nonce)
		if err == nil || strings.Contains(err.Error(), nonce) {
			t.Errorf("%s: Exits = %v, want an error without the nonce", name, err)
		}
	}
}

func TestMissingSocketIsAnError(t *testing.T) {
	dir := t.TempDir()
	client := torcontrol.Client{
		Socket:  filepath.Join(dir, "control.sock"),
		Cookie:  filepath.Join(dir, "control.authcookie"),
		Timeout: 5 * time.Second,
	}
	writeCookie(t, client.Cookie)
	for name, call := range calls {
		if err := call(t.Context(), client); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s with no socket = %v, want an error for the missing socket", name, err)
		}
	}
}
