package site

import (
	"errors"
	"log/slog"
	"net/http"
	"strconv"

	"outrider/internal/platform/httpjson"
)

// siteBody is the body of a create or an update.
type siteBody struct {
	Name string   `json:"name"`
	URLs []string `json:"urls"`
}

// handler serves the site API from its store.
type handler struct {
	store *Store
}

// Routes mounts the site API on mux:
//
//   - GET /api/v1/sites lists the sites by name, 200.
//   - POST /api/v1/sites creates one from {"name", "urls"}, 201 with the site.
//   - GET /api/v1/sites/{id} answers the site, 200.
//   - PUT /api/v1/sites/{id} replaces its name and URLs, 200 with the site.
//   - DELETE /api/v1/sites/{id} deletes it with its scans, 204.
//
// A site is the JSON of Site. A refusal is httpjson's error body: 400 for a
// body that does not decode, or a bad site with fields keyed name, urls or
// urls[i], 404 for an id no site has, and 409 for a name another site has
// (field name) or a site with a scan queued or running. A store failure is a
// 500 that names nothing of its cause, which is logged.
//
// The handlers are safe for concurrent use.
func Routes(mux *http.ServeMux, s *Store) {
	h := handler{store: s}
	mux.HandleFunc("GET /api/v1/sites", h.list)
	mux.HandleFunc("POST /api/v1/sites", h.create)
	mux.HandleFunc("GET /api/v1/sites/{id}", h.get)
	mux.HandleFunc("PUT /api/v1/sites/{id}", h.update)
	mux.HandleFunc("DELETE /api/v1/sites/{id}", h.delete)
}

func (h handler) list(w http.ResponseWriter, r *http.Request) {
	sites, err := h.store.List(r.Context())
	if err != nil {
		writeError(w, r, err)
		return
	}
	httpjson.Write(r.Context(), w, http.StatusOK, sites)
}

func (h handler) create(w http.ResponseWriter, r *http.Request) {
	var body siteBody
	if err := httpjson.Decode(r, &body); err != nil {
		httpjson.Error(r.Context(), w, http.StatusBadRequest, err.Error(), nil)
		return
	}
	created, err := h.store.Create(r.Context(), body.Name, body.URLs)
	if err != nil {
		writeError(w, r, err)
		return
	}
	httpjson.Write(r.Context(), w, http.StatusCreated, created)
}

func (h handler) get(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r)
	if !ok {
		writeError(w, r, ErrNotFound)
		return
	}
	got, err := h.store.Get(r.Context(), id)
	if err != nil {
		writeError(w, r, err)
		return
	}
	httpjson.Write(r.Context(), w, http.StatusOK, got)
}

func (h handler) update(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r)
	if !ok {
		writeError(w, r, ErrNotFound)
		return
	}
	var body siteBody
	if err := httpjson.Decode(r, &body); err != nil {
		httpjson.Error(r.Context(), w, http.StatusBadRequest, err.Error(), nil)
		return
	}
	updated, err := h.store.Update(r.Context(), id, body.Name, body.URLs)
	if err != nil {
		writeError(w, r, err)
		return
	}
	httpjson.Write(r.Context(), w, http.StatusOK, updated)
}

func (h handler) delete(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r)
	if !ok {
		writeError(w, r, ErrNotFound)
		return
	}
	if err := h.store.Delete(r.Context(), id); err != nil {
		writeError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// pathID reads the {id} of r's path. ok is false when it is not a positive
// integer, which no site has as its id.
func pathID(r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	return id, err == nil && id > 0
}

// writeError answers err, an error of the store, with its status and
// message.
func writeError(w http.ResponseWriter, r *http.Request, err error) {
	ctx := r.Context()
	if invalid, ok := errors.AsType[*ValidationError](err); ok {
		httpjson.Error(ctx, w, http.StatusBadRequest, "the site is not valid", invalid.Fields)
		return
	}
	switch {
	case errors.Is(err, ErrNotFound):
		httpjson.Error(ctx, w, http.StatusNotFound, ErrNotFound.Error(), nil)
	case errors.Is(err, ErrNameTaken):
		httpjson.Error(ctx, w, http.StatusConflict, ErrNameTaken.Error(), map[string]string{"name": ErrNameTaken.Error()})
	case errors.Is(err, ErrBusy):
		httpjson.Error(ctx, w, http.StatusConflict, ErrBusy.Error(), nil)
	default:
		slog.ErrorContext(ctx, "site request failed", "method", r.Method, "path", r.URL.Path, "error", err)
		httpjson.Error(ctx, w, http.StatusInternalServerError, "internal error", nil)
	}
}
