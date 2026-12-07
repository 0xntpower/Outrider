package mcptransport_test

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"outrider/internal/platform/db"
	mcptransport "outrider/internal/transport/mcp"
)

// fakeAPI stands in for the server's mux: it answers what a test registered
// and records every request the tools send it.
//
// Safe for concurrent use: the tools call it from the MCP server's request
// goroutines while the test reads what it recorded.
type fakeAPI struct {
	t   *testing.T
	mux *http.ServeMux
	mu  sync.Mutex
	got []apiRequest
}

// apiRequest is one request a tool sent the API.
type apiRequest struct {
	method, path, body string
}

func newFakeAPI(t *testing.T) *fakeAPI {
	t.Helper()
	return &fakeAPI{t: t, mux: http.NewServeMux()}
}

// answer registers pattern to answer status with body as JSON.
func (f *fakeAPI) answer(pattern string, status int, body string) {
	f.mux.HandleFunc(pattern, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		if _, err := io.WriteString(w, body); err != nil {
			f.t.Errorf("answer %s: %v", pattern, err)
		}
	})
}

// handle registers h for pattern.
func (f *fakeAPI) handle(pattern string, h http.HandlerFunc) {
	f.mux.HandleFunc(pattern, h)
}

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		f.t.Errorf("read the body of %s %s: %v", r.Method, r.URL.Path, err)
	}
	f.mu.Lock()
	f.got = append(f.got, apiRequest{method: r.Method, path: r.URL.Path, body: string(body)})
	f.mu.Unlock()
	// The handler a test registered reads the body as the real one does.
	r.Body = io.NopCloser(bytes.NewReader(body))
	f.mux.ServeHTTP(w, r)
}

// requests is every request the tools sent, in order.
func (f *fakeAPI) requests() []apiRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.got)
}

// testKey is the confirmation key every test server signs with.
var testKey = bytes.Repeat([]byte{7}, 32)

// logLines keeps what a test server logs, one JSON line per record.
//
// Safe for concurrent use: the server logs from its request goroutines while
// the test reads.
type logLines struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *logLines) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

// String is every line logged so far.
func (l *logLines) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

// served is an MCP server under test: where it listens, and what it logged.
type served struct {
	*httptest.Server
	log *logLines
}

// spentAt is the record of spent confirmations in the database at path,
// which it creates when it is missing and closes when the test ends.
func spentAt(t *testing.T, path string) mcptransport.Spender {
	t.Helper()
	d, err := db.Open(t.Context(), path)
	if err != nil {
		t.Fatalf("open the database: %v", err)
	}
	t.Cleanup(func() {
		if err := d.Close(); err != nil {
			t.Errorf("close the database: %v", err)
		}
	})
	if err := db.Migrate(t.Context(), d); err != nil {
		t.Fatalf("migrate the database: %v", err)
	}
	return db.NewSpentConfirmations(d)
}

// serve is the MCP server on api, listening until the test ends, with a
// record of spent confirmations of its own.
func serve(t *testing.T, api http.Handler) served {
	t.Helper()
	return listen(t, api, spentAt(t, filepath.Join(t.TempDir(), "outrider.db")), nil)
}

// serveAt is serve with a server whose clock reads now.
func serveAt(t *testing.T, api http.Handler, now func() time.Time) served {
	t.Helper()
	return listen(t, api, spentAt(t, filepath.Join(t.TempDir(), "outrider.db")), now)
}

// listen serves the MCP server on api with spent, its clock reading now or
// time.Now when now is nil, until the test ends, its log kept.
func listen(t *testing.T, api http.Handler, spent mcptransport.Spender, now func() time.Time) served {
	t.Helper()
	log := &logLines{}
	d := mcptransport.Deps{API: api, Key: testKey, Spent: spent, Version: "test", Log: slog.New(slog.NewJSONHandler(log, nil))}
	h := mcptransport.Handler(d)
	if now != nil {
		h = mcptransport.HandlerAt(d, now)
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return served{Server: srv, log: log}
}

// connect serves the MCP server on api and connects a client to it, as an
// agent's client connects.
func connect(t *testing.T, api http.Handler) *mcp.ClientSession {
	t.Helper()
	return dial(t, serve(t, api))
}

// dial connects a client to srv.
func dial(t *testing.T, srv served) *mcp.ClientSession {
	t.Helper()
	client := mcp.NewClient(&mcp.Implementation{Name: "outrider-test", Version: "1.0.0"}, nil)
	transport := &mcp.StreamableClientTransport{Endpoint: srv.URL, DisableStandaloneSSE: true, MaxRetries: -1}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	session, err := client.Connect(ctx, transport, nil)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(func() {
		// A stateless server holds no session, so the close says nothing
		// about it.
		_ = session.Close()
	})
	return session
}

// callTool calls the tool name with args, none when nil.
func callTool(t *testing.T, session *mcp.ClientSession, name string, args any) *mcp.CallToolResult {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return res
}

// text is the one text block a tool's result carries.
func text(t *testing.T, res *mcp.CallToolResult) string {
	t.Helper()
	if len(res.Content) != 1 {
		t.Fatalf("result carries %d content blocks, want 1", len(res.Content))
	}
	block, ok := res.Content[0].(*mcp.TextContent)
	if !ok {
		t.Fatalf("result content is %T, want text", res.Content[0])
	}
	return block.Text
}
