package mcptransport_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	mcptransport "outrider/internal/transport/mcp"
)

// statusJSON is what the status route answers in these tests.
const statusJSON = `{"version":"0.3.0","tor_ready":false}`

// statusAPI is a fake API whose status route answers statusJSON.
func statusAPI(t *testing.T) *fakeAPI {
	t.Helper()
	api := newFakeAPI(t)
	api.answer("GET /api/v1/status", http.StatusOK, statusJSON)
	return api
}

func TestAToolCallNeedsNoSession(t *testing.T) {
	srv := serve(t, statusAPI(t))
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"status_view","arguments":{}}}`
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL, strings.NewReader(body))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatalf("POST tools/call: %v", err)
	}
	defer resp.Body.Close()
	got, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read the answer: %v", err)
	}
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(got), statusJSON) {
		t.Fatalf("a tools/call with no initialize = %d %s, want 200 with %s", resp.StatusCode, got, statusJSON)
	}
	if id := resp.Header.Get("Mcp-Session-Id"); id != "" {
		t.Fatalf("the answer opened session %q, want none", id)
	}
}

func TestEveryConnectionListsTheTools(t *testing.T) {
	api := statusAPI(t)
	for i := range 2 {
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		list, err := connect(t, api).ListTools(ctx, nil)
		cancel()
		if err != nil {
			t.Fatalf("connection %d: list the tools: %v", i+1, err)
		}
		if !slices.ContainsFunc(list.Tools, func(tool *mcp.Tool) bool { return tool.Name == "status_view" }) {
			t.Fatalf("connection %d lists no status_view", i+1)
		}
	}
}

func TestServerOffersToolsOnly(t *testing.T) {
	// As sent: a client reads the keys, and logging's field is deprecated.
	encoded, err := json.Marshal(connect(t, statusAPI(t)).InitializeResult().Capabilities)
	if err != nil {
		t.Fatalf("encode the capabilities: %v", err)
	}
	var caps map[string]json.RawMessage
	if err := json.Unmarshal(encoded, &caps); err != nil {
		t.Fatalf("decode the capabilities %s: %v", encoded, err)
	}
	if len(caps) != 1 || caps["tools"] == nil {
		t.Fatalf("capabilities = %s, want tools alone, no prompts, resources or logging", encoded)
	}
}

func TestStatusViewAnswersTheStatusRoute(t *testing.T) {
	api := statusAPI(t)
	session := connect(t, api)
	res := callTool(t, session, "status_view", nil)
	if res.IsError {
		t.Fatalf("status_view refused: %s", text(t, res))
	}
	if got := text(t, res); got != statusJSON {
		t.Fatalf("status_view = %s, want %s", got, statusJSON)
	}
	encoded, err := json.Marshal(res.StructuredContent)
	if err != nil {
		t.Fatalf("encode the structured content: %v", err)
	}
	var status struct {
		Version  string `json:"version"`
		TorReady *bool  `json:"tor_ready"`
	}
	if err := json.Unmarshal(encoded, &status); err != nil || status.Version != "0.3.0" || status.TorReady == nil || *status.TorReady {
		t.Fatalf("structured content = %s (%v), want version 0.3.0 and tor_ready false", encoded, err)
	}
	want := []apiRequest{{method: http.MethodGet, path: "/api/v1/status"}}
	if got := api.requests(); !slices.Equal(got, want) {
		t.Fatalf("the API saw %+v, want %+v", got, want)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	list, err := session.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("list the tools: %v", err)
	}
	i := slices.IndexFunc(list.Tools, func(tool *mcp.Tool) bool { return tool.Name == "status_view" })
	if i < 0 || list.Tools[i].Annotations == nil || !list.Tools[i].Annotations.ReadOnlyHint {
		t.Fatal("status_view is not annotated read-only")
	}
}

// Claude Code saves a result over 50,000 characters to a file and hands the
// model only its path, unless the tool's tools/list entry declares a higher
// limit, up to 500,000, so every tool declares one that covers the budget.
func TestEveryToolDeclaresAResultSizeThatCoversTheBudget(t *testing.T) {
	const key, ceiling = "anthropic/maxResultSizeChars", 500_000
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	list, err := connect(t, newFakeAPI(t)).ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("list the tools: %v", err)
	}
	if len(list.Tools) == 0 {
		t.Fatal("the server lists no tools")
	}
	for _, tool := range list.Tools {
		limit, ok := tool.Meta[key].(float64)
		if !ok || limit < mcptransport.ResultBudget || limit > ceiling {
			t.Errorf("%s declares %s = %v, want %d to %d", tool.Name, key, tool.Meta[key], mcptransport.ResultBudget, ceiling)
		}
	}
}

func TestAToolRefusesAnArgumentItDoesNotTake(t *testing.T) {
	api := statusAPI(t)
	res := callTool(t, connect(t, api), "status_view", map[string]any{"headers": map[string]string{}})
	if !res.IsError || !strings.Contains(text(t, res), "headers") {
		t.Fatalf("status_view with headers = %v %q, want a refusal naming headers", res.IsError, text(t, res))
	}
	if got := api.requests(); len(got) != 0 {
		t.Fatalf("the API saw %+v, want nothing", got)
	}
}

func TestAnAPIRefusalIsAToolError(t *testing.T) {
	api := newFakeAPI(t)
	api.answer("GET /api/v1/status", http.StatusConflict, `{"error":"Tor is not ready.","fields":{}}`)
	res := callTool(t, connect(t, api), "status_view", nil)
	if !res.IsError {
		t.Fatalf("status_view on a refusal = %s, want a tool error", text(t, res))
	}
	if got := text(t, res); got != "Tor is not ready." {
		t.Fatalf("status_view on a refusal says %q, want the API's words", got)
	}
}

func TestAPanicInAToolIsAToolError(t *testing.T) {
	panicking := newFakeAPI(t)
	panicking.handle("GET /api/v1/status", func(http.ResponseWriter, *http.Request) {
		panic("the status route broke")
	})
	res := callTool(t, connect(t, panicking), "status_view", nil)
	if !res.IsError || !strings.Contains(text(t, res), "status_view") {
		t.Fatalf("status_view on a panic = %v %q, want a tool error naming status_view", res.IsError, text(t, res))
	}

	res = callTool(t, connect(t, statusAPI(t)), "status_view", nil)
	if res.IsError {
		t.Fatalf("status_view after a panic refused: %s", text(t, res))
	}
}

func TestAnswerOverBudgetIsRefusedNotCut(t *testing.T) {
	// With its quotes, the answer is 70 KiB exactly.
	res, err := mcptransport.Answer("x", strings.Repeat("a", 70<<10-2))
	if err != nil {
		t.Fatalf("answer: %v", err)
	}
	if !res.IsError || res.StructuredContent != nil {
		t.Fatal("an answer over the budget was not refused")
	}
	got := text(t, res)
	if !strings.Contains(got, "70 KiB") || !strings.Contains(got, "64 KiB") {
		t.Fatalf("the refusal says %q, want its size, 70 KiB, and the budget, 64 KiB", got)
	}
	if strings.Contains(got, strings.Repeat("a", 16)) {
		t.Fatalf("the refusal carries the value: %.100q", got)
	}
}

func TestTheConfirmationKeyNeverPrints(t *testing.T) {
	d := mcptransport.Deps{Key: testKey, Version: "test"}
	var asText, asJSON bytes.Buffer
	for _, h := range []slog.Handler{slog.NewTextHandler(&asText, nil), slog.NewJSONHandler(&asJSON, nil)} {
		slog.New(h).InfoContext(t.Context(), "wired", "deps", d, "key", d.Key)
	}
	// The key is 32 sevens. These are its spellings under fmt, base64 and hex.
	spellings := []string{"7 7 7", "0x7", base64.StdEncoding.EncodeToString(testKey)[:8], "070707"}
	for how, got := range map[string]string{
		"%v":                  fmt.Sprintf("%v", d),
		"%+v":                 fmt.Sprintf("%+v", d),
		"%#v":                 fmt.Sprintf("%#v", d),
		"slog's text handler": asText.String(),
		"slog's JSON handler": asJSON.String(),
	} {
		if !strings.Contains(got, "[redacted]") || slices.ContainsFunc(spellings, func(s string) bool { return strings.Contains(got, s) }) {
			t.Errorf("%s prints %s, want the key as [redacted]", how, got)
		}
	}
}

func TestAnswerOverBudgetRoundsItsSizeUp(t *testing.T) {
	// With its quotes, a string of n-2 letters encodes to n bytes.
	sized := func(n int) *mcp.CallToolResult {
		t.Helper()
		res, err := mcptransport.Answer("x", strings.Repeat("a", n-2))
		if err != nil {
			t.Fatalf("answer: %v", err)
		}
		return res
	}
	if res := sized(64 << 10); res.IsError {
		t.Fatalf("an answer of exactly 64 KiB was refused: %s", text(t, res))
	}
	res := sized(64<<10 + 1)
	if got := text(t, res); !res.IsError || !strings.Contains(got, "answered 65 KiB, over the 64 KiB") {
		t.Fatalf("an answer a byte over 64 KiB says %q, want it refused as 65 KiB", got)
	}
}
