package site_test

import (
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"

	"outrider/internal/site"
)

// errorBody is the shape of every error the API answers with.
type errorBody struct {
	Error  string            `json:"error"`
	Fields map[string]string `json:"fields"`
}

type api struct {
	t   *testing.T
	mux *http.ServeMux
}

func newAPI(t *testing.T, s *site.Store) api {
	t.Helper()
	mux := http.NewServeMux()
	site.Routes(mux, s)
	return api{t: t, mux: mux}
}

// do sends a request with body as JSON, as the request guard in front of the
// mux requires of every write, and returns the recorded answer.
func (a api) do(method, path, body string) *httptest.ResponseRecorder {
	a.t.Helper()
	r := httptest.NewRequestWithContext(a.t.Context(), method, path, strings.NewReader(body))
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	a.mux.ServeHTTP(rec, r)
	return rec
}

func decode[T any](t *testing.T, rec *httptest.ResponseRecorder, wantStatus int) T {
	t.Helper()
	if rec.Code != wantStatus {
		t.Fatalf("status = %d, want %d (body %s)", rec.Code, wantStatus, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("Content-Type = %q, want application/json", ct)
	}
	var v T
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
		t.Fatalf("body %s: %v", rec.Body.String(), err)
	}
	return v
}

func wantError(t *testing.T, rec *httptest.ResponseRecorder, status int, msg string, fields ...string) {
	t.Helper()
	got := decode[errorBody](t, rec, status)
	if got.Error != msg {
		t.Fatalf("error = %q, want %q", got.Error, msg)
	}
	if got.Fields == nil {
		t.Fatal("fields is missing, want an object")
	}
	if keys := slices.Sorted(maps.Keys(got.Fields)); !slices.Equal(keys, fields) {
		t.Fatalf("fields = %v, want keys %v", got.Fields, fields)
	}
}

func sitePath(id int64) string {
	return "/api/v1/sites/" + strconv.FormatInt(id, 10)
}

func TestRoutes(t *testing.T) {
	s, d, active := newStore(t)
	a := newAPI(t, s)

	if list := decode[[]site.Site](t, a.do(http.MethodGet, "/api/v1/sites", ""), http.StatusOK); list == nil || len(list) != 0 {
		t.Fatalf("GET /api/v1/sites with no sites = %#v, want []", list)
	}

	// POST creates.
	created := decode[site.Site](t, a.do(http.MethodPost, "/api/v1/sites",
		`{"name":"Shop","urls":["https://Shop.example","https://shop.example/","http://api.shop.example:8080/v1"]}`), http.StatusCreated)
	if created.ID < 1 || created.Name != "Shop" ||
		!slices.Equal(created.URLs, []string{"https://shop.example/", "http://api.shop.example:8080/v1"}) ||
		!slices.Equal(created.Hosts, []string{"api.shop.example", "shop.example"}) || created.CreatedAt.IsZero() {
		t.Fatalf("POST answered %+v", created)
	}
	raw := a.do(http.MethodGet, sitePath(created.ID), "").Body.String()
	for _, key := range []string{`"id":`, `"name":`, `"urls":`, `"hosts":`, `"created_at":"`} {
		if !strings.Contains(raw, key) {
			t.Fatalf("site JSON %s has no %s", raw, key)
		}
	}

	// POST refusals.
	wantError(t, a.do(http.MethodPost, "/api/v1/sites", `{"name":"","urls":["https://a.example/","ftp://a.example/"]}`),
		http.StatusBadRequest, "the site is not valid", "name", "urls[1]")
	wantError(t, a.do(http.MethodPost, "/api/v1/sites", `{"name":"SHOP","urls":["https://x.example/"]}`),
		http.StatusConflict, "another site has this name", "name")
	wantError(t, a.do(http.MethodPost, "/api/v1/sites", `{"name":"Shop",`),
		http.StatusBadRequest, "the request body is not valid JSON")
	wantError(t, a.do(http.MethodPost, "/api/v1/sites", `{"name":"Other","urls":["https://o.example/"],"id":7}`),
		http.StatusBadRequest, "the request body does not fit this request")

	// GET one.
	got := decode[site.Site](t, a.do(http.MethodGet, sitePath(created.ID), ""), http.StatusOK)
	if got.ID != created.ID || got.Name != created.Name || !slices.Equal(got.URLs, created.URLs) || !got.CreatedAt.Equal(created.CreatedAt) {
		t.Fatalf("GET = %+v, want %+v", got, created)
	}
	for _, path := range []string{sitePath(created.ID + 100), "/api/v1/sites/0", "/api/v1/sites/-1", "/api/v1/sites/shop", "/api/v1/sites/99999999999999999999"} {
		wantError(t, a.do(http.MethodGet, path, ""), http.StatusNotFound, "no such site")
	}

	// GET the list.
	other := decode[site.Site](t, a.do(http.MethodPost, "/api/v1/sites", `{"name":"Bank","urls":["https://bank.example/"]}`), http.StatusCreated)
	list := decode[[]site.Site](t, a.do(http.MethodGet, "/api/v1/sites", ""), http.StatusOK)
	if len(list) != 2 || list[0].ID != other.ID || list[1].ID != created.ID {
		t.Fatalf("GET /api/v1/sites = %+v, want Bank then Shop", list)
	}

	// PUT replaces.
	updated := decode[site.Site](t, a.do(http.MethodPut, sitePath(created.ID), `{"name":"Store","urls":["https://store.example/"]}`), http.StatusOK)
	if updated.ID != created.ID || updated.Name != "Store" || !slices.Equal(updated.URLs, []string{"https://store.example/"}) ||
		!slices.Equal(updated.Hosts, []string{"store.example"}) || !updated.CreatedAt.Equal(created.CreatedAt) {
		t.Fatalf("PUT answered %+v", updated)
	}
	wantError(t, a.do(http.MethodPut, sitePath(created.ID), `{"name":"Store","urls":[]}`),
		http.StatusBadRequest, "the site is not valid", "urls")
	wantError(t, a.do(http.MethodPut, sitePath(created.ID), `{"name":"bank","urls":["https://store.example/"]}`),
		http.StatusConflict, "another site has this name", "name")
	wantError(t, a.do(http.MethodPut, sitePath(created.ID+100), `{"name":"Ghost","urls":["https://g.example/"]}`),
		http.StatusNotFound, "no such site")
	wantError(t, a.do(http.MethodPut, "/api/v1/sites/shop", `{"name":"Ghost","urls":["https://g.example/"]}`),
		http.StatusNotFound, "no such site")
	wantError(t, a.do(http.MethodPut, sitePath(created.ID), `{"name":"Store","urls":"https://store.example/"}`),
		http.StatusBadRequest, "the request body's urls field has the wrong type")

	// DELETE.
	active.busy[created.ID] = true
	wantError(t, a.do(http.MethodDelete, sitePath(created.ID), ""), http.StatusConflict,
		"Cancel this site's queued and running scans and wait for them to end before deleting the site.")
	active.busy[created.ID] = false
	rec := a.do(http.MethodDelete, sitePath(created.ID), "")
	if rec.Code != http.StatusNoContent || rec.Body.Len() != 0 {
		t.Fatalf("DELETE = %d with body %q, want 204 and no body", rec.Code, rec.Body.String())
	}
	wantError(t, a.do(http.MethodDelete, sitePath(created.ID), ""), http.StatusNotFound, "no such site")
	wantError(t, a.do(http.MethodDelete, "/api/v1/sites/shop", ""), http.StatusNotFound, "no such site")

	// A method no route takes.
	if patched := a.do(http.MethodPatch, sitePath(other.ID), `{}`); patched.Code != http.StatusMethodNotAllowed {
		t.Fatalf("PATCH = %d, want 405", patched.Code)
	}

	// A store failure is a 500 that names nothing of the cause.
	if err := d.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	rec = a.do(http.MethodGet, "/api/v1/sites", "")
	wantError(t, rec, http.StatusInternalServerError, "internal error")
	if strings.Contains(rec.Body.String(), "sql") {
		t.Fatalf("500 body %s carries the cause", rec.Body.String())
	}
}
