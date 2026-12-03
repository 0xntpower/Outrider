package scan

import (
	"errors"
	"net/http"

	"outrider/internal/platform/httpjson"
	"outrider/internal/scanner/job"
	"outrider/internal/site"
)

// startBody is the body of a scan's start. Level is text, so a level that
// does not parse reaches Start unset, and the owner gets Start's message.
type startBody struct {
	Level         string      `json:"level"`
	ConfirmAttack bool        `json:"confirm_attack"`
	Headers       job.Headers `json:"headers"`
}

// handler serves the scan API from the service.
type handler struct {
	svc *Service
}

// Routes mounts the scan API on mux:
//
//   - POST /api/v1/sites/{id}/scans starts a scan of the site from
//     {"level": "safe"|"attack", "confirm_attack": bool, "headers":
//     [{"name", "value"}]}, the last two optional, 201 with the scan.
//   - GET /api/v1/sites/{id}/scans lists the site's scans, newest first, 200.
//   - GET /api/v1/scans/{id} answers the scan's View, 200.
//   - GET /api/v1/scans/{id}/findings answers its FindingsView, 200.
//   - POST /api/v1/scans/{id}/cancel asks the worker to stop it, 202 with no
//     body, since the scan ends once its scanners have stopped.
//   - DELETE /api/v1/scans/{id} deletes a scan that has ended, 204.
//
// A scan is the JSON of Scan. A refusal is httpjson's error body: 400 for a
// body that does not decode, or a start Start refuses, with Start's message
// for the owner, 404 for an id no site or scan has, and 409 for a cancel of a
// scan that has ended or a delete of one that has not, each with its own
// message for the owner. A failure of the
// server's own is a 500 that names nothing of its cause, which is logged.
//
// The headers are the scan's session. No handler logs a request's body, and
// no answer holds a header's value: Start's messages name a header by its
// position alone.
//
// The handlers are safe for concurrent use.
func Routes(mux *http.ServeMux, svc *Service) {
	h := handler{svc: svc}
	mux.HandleFunc("POST /api/v1/sites/{id}/scans", h.start)
	mux.HandleFunc("GET /api/v1/sites/{id}/scans", h.list)
	mux.HandleFunc("GET /api/v1/scans/{id}", h.get)
	mux.HandleFunc("GET /api/v1/scans/{id}/findings", h.findings)
	mux.HandleFunc("POST /api/v1/scans/{id}/cancel", h.cancel)
	mux.HandleFunc("DELETE /api/v1/scans/{id}", h.delete)
}

func (h handler) start(w http.ResponseWriter, r *http.Request) {
	siteID, ok := httpjson.PathID(r)
	if !ok {
		writeError(w, r, site.ErrNotFound)
		return
	}
	var body startBody
	if err := httpjson.Decode(r, &body); err != nil {
		httpjson.Error(r.Context(), w, http.StatusBadRequest, err.Error(), nil)
		return
	}
	// A level that does not parse stays unset, which Start refuses with the
	// message that names the two levels.
	var level job.Level
	if l, err := job.ParseLevel(body.Level); err == nil {
		level = l
	}
	started, err := h.svc.Start(r.Context(), siteID, level, body.ConfirmAttack, body.Headers)
	if err != nil {
		writeError(w, r, err)
		return
	}
	httpjson.Write(r.Context(), w, http.StatusCreated, started)
}

func (h handler) list(w http.ResponseWriter, r *http.Request) {
	siteID, ok := httpjson.PathID(r)
	if !ok {
		writeError(w, r, site.ErrNotFound)
		return
	}
	scans, err := h.svc.List(r.Context(), siteID)
	if err != nil {
		writeError(w, r, err)
		return
	}
	httpjson.Write(r.Context(), w, http.StatusOK, scans)
}

func (h handler) get(w http.ResponseWriter, r *http.Request) {
	id, ok := httpjson.PathID(r)
	if !ok {
		writeError(w, r, ErrNotFound)
		return
	}
	v, err := h.svc.View(r.Context(), id)
	if err != nil {
		writeError(w, r, err)
		return
	}
	httpjson.Write(r.Context(), w, http.StatusOK, v)
}

func (h handler) findings(w http.ResponseWriter, r *http.Request) {
	id, ok := httpjson.PathID(r)
	if !ok {
		writeError(w, r, ErrNotFound)
		return
	}
	v, err := h.svc.FindingsView(r.Context(), id)
	if err != nil {
		writeError(w, r, err)
		return
	}
	httpjson.Write(r.Context(), w, http.StatusOK, v)
}

func (h handler) cancel(w http.ResponseWriter, r *http.Request) {
	id, ok := httpjson.PathID(r)
	if !ok {
		writeError(w, r, ErrNotFound)
		return
	}
	if err := h.svc.Cancel(r.Context(), id); err != nil {
		writeError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusAccepted)
}

func (h handler) delete(w http.ResponseWriter, r *http.Request) {
	id, ok := httpjson.PathID(r)
	if !ok {
		writeError(w, r, ErrNotFound)
		return
	}
	if err := h.svc.Delete(r.Context(), id); err != nil {
		writeError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// writeError answers err, an error of the service, with its status and
// message.
func writeError(w http.ResponseWriter, r *http.Request, err error) {
	ctx := r.Context()
	if refused, ok := errors.AsType[invalid](err); ok {
		httpjson.Error(ctx, w, http.StatusBadRequest, string(refused), nil)
		return
	}
	if refused, ok := errors.AsType[conflict](err); ok {
		httpjson.Error(ctx, w, http.StatusConflict, string(refused), nil)
		return
	}
	switch {
	case errors.Is(err, ErrNotFound):
		httpjson.Error(ctx, w, http.StatusNotFound, ErrNotFound.Error(), nil)
	case errors.Is(err, site.ErrNotFound):
		httpjson.Error(ctx, w, http.StatusNotFound, site.ErrNotFound.Error(), nil)
	default:
		httpjson.InternalError(w, r, err)
	}
}
