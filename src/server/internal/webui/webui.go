// Package webui serves the dashboard: the Solid build embedded from dist/ at
// compile time, with the single-page-app fallback that answers every page
// route with index.html for the client-side router to take.
package webui

import (
	"embed"
	"errors"
	"io/fs"
	"log/slog"
	"net/http"
	"path"
	"strings"
)

const (
	// notBuilt is the 503 body a page route gets from a binary built
	// without the UI.
	notBuilt = "The UI was not built into this binary."

	indexFile = "index.html"
	// assetsDir holds the bundler's output, whose file names carry a hash of
	// their content. A changed file gets a new name, so a client may keep
	// one for good.
	assetsDir   = "assets/"
	cacheAssets = "public, max-age=31536000, immutable"
	// index.html names the current assets, so a client revalidates it on
	// every load and picks up a new release at once.
	cacheIndex = "no-cache"
)

// embedded is the UI build, copied into dist/ before the server is compiled.
// A build without the UI embeds dist/.gitkeep alone. The all: prefix is what
// lets the pattern match that dotfile, without which the build would fail.
//
//go:embed all:dist
var embedded embed.FS

// Handler serves the UI embedded in this binary, as HandlerFS does.
func Handler() http.Handler {
	dist, err := fs.Sub(embedded, "dist")
	if err != nil {
		// fs.Sub fails only on an invalid path, and "dist" is a valid one.
		panic("webui: " + err.Error())
	}
	return HandlerFS(dist)
}

// HandlerFS serves the UI build in fsys, whose root holds index.html.
//
// A request path with a file extension names a file. It is served from fsys
// or answered 404, never with index.html, so a missing script fails in the
// browser rather than parsing a page as code. Files under assets/ are marked
// immutable for a year. Any other path is a page route of the single-page app
// and gets index.html marked no-cache. When fsys holds no index.html, every
// page route gets 503 saying the UI was not built in.
//
// fsys must not change while the handler serves. The handler is safe for
// concurrent use.
func HandlerFS(fsys fs.FS) http.Handler {
	_, err := fs.Stat(fsys, indexFile)
	// Any other error leaves the page routes on, where serving index.html
	// reports it as a 500 rather than claiming the UI was never built.
	return handler{fsys: fsys, hasIndex: !errors.Is(err, fs.ErrNotExist)}
}

type handler struct {
	fsys     fs.FS
	hasIndex bool
}

func (h handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
	if path.Ext(name) == "" {
		h.servePage(w, r)
		return
	}
	h.serveFile(w, r, name)
}

func (h handler) servePage(w http.ResponseWriter, r *http.Request) {
	if !h.hasIndex {
		http.Error(w, notBuilt, http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Cache-Control", cacheIndex)
	http.ServeFileFS(w, r, h.fsys, indexFile)
}

// serveFile serves name, a cleaned path relative to the root of fsys.
func (h handler) serveFile(w http.ResponseWriter, r *http.Request, name string) {
	info, err := fs.Stat(h.fsys, name)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		http.NotFound(w, r)
		return
	case err != nil:
		slog.ErrorContext(r.Context(), "UI file unreadable", "path", name, "error", err)
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	case info.IsDir():
		// A directory is no file, and http.ServeFileFS would list it.
		http.NotFound(w, r)
		return
	}
	if strings.HasPrefix(name, assetsDir) {
		w.Header().Set("Cache-Control", cacheAssets)
	}
	//nolint:gosec // G703 assumes an OS path. name is cleaned against the root, and an fs.FS refuses any name outside its root.
	http.ServeFileFS(w, r, h.fsys, name)
}
