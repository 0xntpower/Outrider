package httpjson_test

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"outrider/internal/platform/httpjson"
)

type body struct {
	Name string   `json:"name"`
	URLs []string `json:"urls"`
}

func request(t *testing.T, payload string) *http.Request {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, "/api/v1/sites", strings.NewReader(payload))
	r.Header.Set("Content-Type", "application/json")
	return r
}

func TestDecodeReadsOneObject(t *testing.T) {
	var got body
	if err := httpjson.Decode(request(t, ` {"name":"Shop","urls":["https://example.com"]} `+"\n"), &got); err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if got.Name != "Shop" || len(got.URLs) != 1 || got.URLs[0] != "https://example.com" {
		t.Fatalf("Decode = %+v", got)
	}
}

func TestDecodeTakesABodyOfExactlyOneMiB(t *testing.T) {
	const limit = 1 << 20
	prefix, suffix := `{"name":"`, `"}`
	payload := prefix + strings.Repeat("a", limit-len(prefix)-len(suffix)) + suffix
	var got body
	if err := httpjson.Decode(request(t, payload), &got); err != nil {
		t.Fatalf("Decode of a %d byte body: %v", len(payload), err)
	}
}

func TestDecodeRefusals(t *testing.T) {
	const limit = 1 << 20
	cases := []struct {
		name, payload, want string
	}{
		{"empty", "", "the request body is empty"},
		{"blank", "  \n", "the request body is empty"},
		{"over the limit", `{"name":"` + strings.Repeat("a", limit) + `"}`, "the request body is over 1 MiB"},
		{"malformed", `{"name":`, "the request body is not valid JSON"},
		{"not JSON", `name=Shop`, "the request body is not valid JSON"},
		{"unknown field", `{"name":"Shop","owner":"me"}`, "the request body does not fit this request"},
		{"not an object", `["Shop"]`, "the request body does not fit this request"},
		{"wrong type", `{"name":"Shop","urls":"https://example.com"}`, "the request body's urls field has the wrong type"},
		{"trailing value", `{"name":"Shop"} {"name":"Other"}`, "the request body holds more than one JSON value"},
		{"trailing junk", `{"name":"Shop"}}`, "the request body holds more than one JSON value"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var got body
			err := httpjson.Decode(request(t, tc.payload), &got)
			if err == nil {
				t.Fatalf("Decode(%.40q) accepted it", tc.payload)
			}
			if err.Error() != tc.want {
				t.Fatalf("Decode(%.40q) = %q, want %q", tc.payload, err, tc.want)
			}
		})
	}
}

func TestWriteSendsJSON(t *testing.T) {
	rec := httptest.NewRecorder()
	httpjson.Write(t.Context(), rec, http.StatusCreated, body{Name: "Shop", URLs: []string{"https://example.com/"}})
	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("Content-Type = %q, want application/json", ct)
	}
	if got, want := strings.TrimSpace(rec.Body.String()), `{"name":"Shop","urls":["https://example.com/"]}`; got != want {
		t.Fatalf("body = %s, want %s", got, want)
	}
}

func TestWriteAnswers500WhenTheValueCannotEncode(t *testing.T) {
	rec := httptest.NewRecorder()
	httpjson.Write(t.Context(), rec, http.StatusOK, map[string]any{"c": make(chan int)})
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", rec.Code)
	}
	assertError(t, rec, "internal error", map[string]string{})
}

func TestErrorBody(t *testing.T) {
	rec := httptest.NewRecorder()
	httpjson.Error(t.Context(), rec, http.StatusBadRequest, "the site is not valid", map[string]string{"urls[1]": "the URL has no host"})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
	assertError(t, rec, "the site is not valid", map[string]string{"urls[1]": "the URL has no host"})

	// No fields still sends an empty object, so a client reads one shape.
	rec = httptest.NewRecorder()
	httpjson.Error(t.Context(), rec, http.StatusNotFound, "no such site", nil)
	if got, want := strings.TrimSpace(rec.Body.String()), `{"error":"no such site","fields":{}}`; got != want {
		t.Fatalf("body = %s, want %s", got, want)
	}
}

func TestPathID(t *testing.T) {
	cases := []struct {
		id     string
		want   int64
		wantOK bool
	}{
		{"1", 1, true},
		{"9223372036854775807", 9223372036854775807, true},
		{"0", 0, false},
		{"-1", 0, false},
		// strconv reads a leading plus, as the routes always have.
		{"+1", 1, true},
		{"1.5", 0, false},
		{"shop", 0, false},
		{"99999999999999999999", 0, false},
		{"", 0, false},
	}
	for _, tc := range cases {
		r := httptest.NewRequest(http.MethodGet, "/api/v1/scans/x", nil)
		r.SetPathValue("id", tc.id)
		got, ok := httpjson.PathID(r)
		if ok != tc.wantOK || (ok && got != tc.want) {
			t.Errorf("PathID(%q) = %d, %v, want %d, %v", tc.id, got, ok, tc.want, tc.wantOK)
		}
	}
}

func TestInternalErrorNamesNothingOfTheCause(t *testing.T) {
	rec := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/v1/scans/1", nil)
	httpjson.InternalError(rec, r, errors.New("sql: database is closed"))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", rec.Code)
	}
	assertError(t, rec, "internal error", map[string]string{})
	if strings.Contains(rec.Body.String(), "sql") {
		t.Fatalf("500 body %s carries the cause", rec.Body.String())
	}
}

func assertError(t *testing.T, rec *httptest.ResponseRecorder, msg string, fields map[string]string) {
	t.Helper()
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("Content-Type = %q, want application/json", ct)
	}
	var got struct {
		Error  string            `json:"error"`
		Fields map[string]string `json:"fields"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("body %q: %v", rec.Body.String(), err)
	}
	if got.Error != msg {
		t.Fatalf("error = %q, want %q", got.Error, msg)
	}
	if got.Fields == nil || len(got.Fields) != len(fields) {
		t.Fatalf("fields = %v, want %v", got.Fields, fields)
	}
	for k, v := range fields {
		if got.Fields[k] != v {
			t.Fatalf("fields[%s] = %q, want %q", k, got.Fields[k], v)
		}
	}
}
