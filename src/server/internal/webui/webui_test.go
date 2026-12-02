package webui_test

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/fstest"

	"outrider/internal/webui"
)

const (
	indexHTML = "<!doctype html><title>Outrider</title>"
	appJS     = "console.log(1)"
)

func builtUI() fstest.MapFS {
	return fstest.MapFS{
		"index.html":    {Data: []byte(indexHTML)},
		"assets/app.js": {Data: []byte(appJS)},
	}
}

func get(t *testing.T, h http.Handler, target string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
	return rec
}

func TestHandlerSPAFallback(t *testing.T) {
	rec := get(t, webui.HandlerFS(builtUI()), "/settings")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if got := rec.Body.String(); got != indexHTML {
		t.Fatalf("body = %q, want index.html", got)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-cache" {
		t.Fatalf("Cache-Control = %q, want no-cache", got)
	}
}

func TestHandlerServesAssetImmutable(t *testing.T) {
	rec := get(t, webui.HandlerFS(builtUI()), "/assets/app.js")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if got := rec.Body.String(); got != appJS {
		t.Fatalf("body = %q, want app.js", got)
	}
	want := "public, max-age=31536000, immutable"
	if got := rec.Header().Get("Cache-Control"); got != want {
		t.Fatalf("Cache-Control = %q, want %q", got, want)
	}
}

func TestHandlerMissingAssetIs404(t *testing.T) {
	rec := get(t, webui.HandlerFS(builtUI()), "/assets/missing.js")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", rec.Code)
	}
	if got := rec.Body.String(); got == indexHTML {
		t.Fatal("a missing asset was answered with index.html")
	}
}

func TestHandlerWithoutUIIs503(t *testing.T) {
	noUI := fstest.MapFS{".gitkeep": {Data: nil}}
	rec := get(t, webui.HandlerFS(noUI), "/")
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", rec.Code)
	}
	if got := rec.Body.String(); got != "The UI was not built into this binary.\n" {
		t.Fatalf("body = %q", got)
	}
}
