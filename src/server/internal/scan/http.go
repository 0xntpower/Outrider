package scan

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"mime"
	"net/http"

	"outrider/internal/platform/httpjson"
	"outrider/internal/report"
	"outrider/internal/scanner/job"
	"outrider/internal/site"
)

// exportPolicy is the export's Content-Security-Policy header: the report's
// own policy, and a sandbox, so a browser that shows the answer in place
// rather than saving it runs nothing and gives it an opaque origin, never
// Outrider's.
const exportPolicy = report.ContentSecurityPolicy + "; sandbox"

// startBody is the body of a scan's start. Level is text, so a level that
// does not parse reaches Start unset, and the owner gets Start's message.
// Route is the route's JSON as it came, nil when the body has none, which
// means direct. Anything else but "direct" or "tor", null and a number
// included, reaches Start unset, so a client's bug never sends a scan meant
// for Tor from the host's own address.
type startBody struct {
	Level         string          `json:"level"`
	Route         json.RawMessage `json:"route"`
	ConfirmAttack bool            `json:"confirm_attack"`
	Headers       job.Headers     `json:"headers"`
}

// handler serves the scan API from the service. version is Outrider's, which
// each export names.
type handler struct {
	svc     *Service
	version string
}

// Routes mounts the scan API on mux:
//
//   - POST /api/v1/sites/{id}/scans starts a scan of the site from
//     {"level": "safe"|"attack", "route": "direct"|"tor", "confirm_attack":
//     bool, "headers": [{"name", "value"}]}, the last three optional, a
//     missing route meaning direct, 201 with the scan.
//   - GET /api/v1/sites/{id}/scans lists the site's scans, newest first, 200.
//   - GET /api/v1/scans/{id} answers the scan's View, 200.
//   - GET /api/v1/scans/{id}/findings answers its FindingsView, 200.
//   - POST /api/v1/scans/{id}/cancel asks the worker to stop it, 202 with no
//     body, since the scan ends once its scanners have stopped.
//   - DELETE /api/v1/scans/{id} deletes a scan that has ended, 204.
//   - GET /api/v1/scans/{id}/export answers the scan's Report, rendered by
//     report.Render, 200, in any state of the scan. It is an attachment
//     named by report.Filename, never cached, under the report's
//     Content-Security-Policy with a sandbox. version is the Outrider
//     version the report names.
//   - GET /api/v1/status answers the service's Readiness at version,
//     {"version": string, "tor_ready": bool}, 200 whether or not Tor
//     answers.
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
func Routes(mux *http.ServeMux, svc *Service, version string) {
	h := handler{svc: svc, version: version}
	mux.HandleFunc("POST /api/v1/sites/{id}/scans", h.start)
	mux.HandleFunc("GET /api/v1/sites/{id}/scans", h.list)
	mux.HandleFunc("GET /api/v1/scans/{id}", h.get)
	mux.HandleFunc("GET /api/v1/scans/{id}/findings", h.findings)
	mux.HandleFunc("POST /api/v1/scans/{id}/cancel", h.cancel)
	mux.HandleFunc("DELETE /api/v1/scans/{id}", h.delete)
	mux.HandleFunc("GET /api/v1/scans/{id}/export", h.export)
	mux.HandleFunc("GET /api/v1/status", h.status)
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
	// A level or route that does not parse stays unset, which Start refuses
	// with the message that names the two.
	var level job.Level
	if l, err := job.ParseLevel(body.Level); err == nil {
		level = l
	}
	route := RouteDirect
	if body.Route != nil {
		route = 0
		var text string
		if json.Unmarshal(body.Route, &text) == nil {
			if rt, err := ParseRoute(text); err == nil {
				route = rt
			}
		}
	}
	started, err := h.svc.Start(r.Context(), siteID, level, route, body.ConfirmAttack, body.Headers)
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

func (h handler) export(w http.ResponseWriter, r *http.Request) {
	id, ok := httpjson.PathID(r)
	if !ok {
		writeError(w, r, ErrNotFound)
		return
	}
	rep, err := h.svc.Report(r.Context(), id, h.version)
	if err != nil {
		writeError(w, r, err)
		return
	}
	// Rendered whole before the status goes out, so a failure is a 500 and
	// never a 200 with half a report.
	var page bytes.Buffer
	if err := report.Render(&page, rep); err != nil {
		httpjson.InternalError(w, r, err)
		return
	}
	header := w.Header()
	header.Set("Content-Type", "text/html; charset=utf-8")
	header.Set("Content-Disposition",
		mime.FormatMediaType("attachment", map[string]string{"filename": report.Filename(rep.SiteName, id)}))
	header.Set("Content-Security-Policy", exportPolicy)
	header.Set("X-Content-Type-Options", "nosniff")
	header.Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	if _, err := page.WriteTo(w); err != nil {
		// The status line has gone out, so the client cannot be told.
		slog.WarnContext(r.Context(), "scan export not written", "scan_id", id, "error", err)
	}
}

func (h handler) status(w http.ResponseWriter, r *http.Request) {
	httpjson.Write(r.Context(), w, http.StatusOK, h.svc.Readiness(r.Context(), h.version))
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
