package finding_test

import (
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"

	"outrider/internal/finding"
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

func newAPI(t *testing.T, s *finding.Store) api {
	t.Helper()
	mux := http.NewServeMux()
	finding.Routes(mux, s)
	return api{t: t, mux: mux}
}

// do sends a request with body as JSON, as the request guard in front of the
// mux requires of every write but DELETE, and returns the recorded answer.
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

func wantNoContent(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	if rec.Code != http.StatusNoContent || rec.Body.Len() != 0 {
		t.Fatalf("status = %d with body %q, want 204 and no body", rec.Code, rec.Body.String())
	}
}

func wantError(t *testing.T, rec *httptest.ResponseRecorder, status int, msg string, fields ...string) {
	t.Helper()
	if rec.Code != status {
		t.Fatalf("status = %d, want %d (body %s)", rec.Code, status, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("Content-Type = %q, want application/json", ct)
	}
	var got errorBody
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("body %s: %v", rec.Body.String(), err)
	}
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

func dismissalsPath(siteID int64) string {
	return "/api/v1/sites/" + strconv.FormatInt(siteID, 10) + "/dismissals"
}

func TestRoutes(t *testing.T) {
	s, d := newStore(t)
	a := newAPI(t, s)
	shop := addSite(t, d, "Shop")
	path := dismissalsPath(shop)
	fp := sample()[0].Fingerprint()
	unseen := strings.Repeat("0", 64)

	// POST dismisses, and dismissing again replaces the reason.
	wantNoContent(t, a.do(http.MethodPost, path, `{"fingerprint":"`+fp+`","reason":"  served on purpose  "}`))
	if got := dismissals(t, s, shop)[fp]; got.Reason != "served on purpose" {
		t.Fatalf("after POST, the dismissal is %+v", got)
	}
	wantNoContent(t, a.do(http.MethodPost, path, `{"fingerprint":"`+fp+`","reason":"accepted"}`))
	if got := dismissals(t, s, shop)[fp]; got.Reason != "accepted" {
		t.Fatalf("after a second POST, the dismissal is %+v", got)
	}
	// The reason is optional, and the fingerprint need not be a stored one's.
	wantNoContent(t, a.do(http.MethodPost, path, `{"fingerprint":"`+unseen+`"}`))
	if got, ok := dismissals(t, s, shop)[unseen]; !ok || got.Reason != "" {
		t.Fatalf("after a POST without a reason, the dismissal is %+v, %v", got, ok)
	}

	// POST refusals.
	wantError(t, a.do(http.MethodPost, path, `{"fingerprint":"`+strings.ToUpper(fp)+`"}`),
		http.StatusBadRequest, "the dismissal is not valid", "fingerprint")
	wantError(t, a.do(http.MethodPost, path, `{"fingerprint":"`+fp+`","reason":"`+strings.Repeat("x", 501)+`"}`),
		http.StatusBadRequest, "the dismissal is not valid", "reason")
	wantError(t, a.do(http.MethodPost, path, `{"reason":"a\u0007b"}`),
		http.StatusBadRequest, "the dismissal is not valid", "fingerprint", "reason")
	wantError(t, a.do(http.MethodPost, path, `{"fingerprint":`), http.StatusBadRequest, "the request body is not valid JSON")
	wantError(t, a.do(http.MethodPost, path, `{"fingerprint":"`+fp+`","site_id":1}`),
		http.StatusBadRequest, "the request body does not fit this request")
	for _, p := range []string{dismissalsPath(shop + 100), "/api/v1/sites/0/dismissals", "/api/v1/sites/shop/dismissals"} {
		wantError(t, a.do(http.MethodPost, p, `{"fingerprint":"`+fp+`"}`), http.StatusNotFound, "no such site")
	}
	if got := dismissals(t, s, shop); len(got) != 2 || got[fp].Reason != "accepted" {
		t.Fatalf("after the refusals, Dismissals = %+v, want the 2 made before", got)
	}

	// DELETE lifts one, and answers 204 again once the site no longer has it.
	for range 2 {
		wantNoContent(t, a.do(http.MethodDelete, path+"/"+fp, ""))
		if _, ok := dismissals(t, s, shop)[fp]; ok {
			t.Fatal("the dismissal is still there after DELETE")
		}
	}
	wantError(t, a.do(http.MethodDelete, path+"/"+strings.ToUpper(fp), ""),
		http.StatusBadRequest, "the dismissal is not valid", "fingerprint")
	wantError(t, a.do(http.MethodDelete, dismissalsPath(shop+100)+"/"+unseen, ""), http.StatusNotFound, "no such site")
	wantError(t, a.do(http.MethodDelete, "/api/v1/sites/shop/dismissals/"+unseen, ""), http.StatusNotFound, "no such site")
	if _, ok := dismissals(t, s, shop)[unseen]; !ok {
		t.Fatal("a refused DELETE lifted the other dismissal")
	}

	// A method no route takes.
	if listed := a.do(http.MethodGet, path, ""); listed.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET %s = %d, want 405", path, listed.Code)
	}

	// A store failure is a 500 that names nothing of the cause.
	if err := d.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	rec := a.do(http.MethodPost, path, `{"fingerprint":"`+fp+`"}`)
	wantError(t, rec, http.StatusInternalServerError, "internal error")
	if strings.Contains(rec.Body.String(), "sql") {
		t.Fatalf("500 body %s carries the cause", rec.Body.String())
	}
}
