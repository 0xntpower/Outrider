package finding

import (
	"errors"
	"log/slog"
	"net/http"
	"strconv"

	"outrider/internal/platform/httpjson"
)

// dismissalBody is the body of a dismissal.
type dismissalBody struct {
	Fingerprint string `json:"fingerprint"`
	Reason      string `json:"reason"`
}

// handler serves the dismissal API from its store.
type handler struct {
	store *Store
}

// Routes mounts the dismissal API on mux:
//
//   - POST /api/v1/sites/{id}/dismissals dismisses a finding on the site from
//     {"fingerprint", "reason"}, the reason optional, 204.
//   - DELETE /api/v1/sites/{id}/dismissals/{fingerprint} lifts a dismissal,
//     204 whether or not the site had it.
//
// A refusal is httpjson's error body: 400 for a body that does not decode, or
// a bad fingerprint or reason with fields keyed fingerprint or reason, and 404
// for an id no site has. A store failure is a 500 that names nothing of its
// cause, which is logged.
//
// The handlers are safe for concurrent use.
func Routes(mux *http.ServeMux, s *Store) {
	h := handler{store: s}
	mux.HandleFunc("POST /api/v1/sites/{id}/dismissals", h.dismiss)
	mux.HandleFunc("DELETE /api/v1/sites/{id}/dismissals/{fingerprint}", h.undismiss)
}

func (h handler) dismiss(w http.ResponseWriter, r *http.Request) {
	siteID, ok := pathID(r)
	if !ok {
		writeError(w, r, ErrSiteNotFound)
		return
	}
	var body dismissalBody
	if err := httpjson.Decode(r, &body); err != nil {
		httpjson.Error(r.Context(), w, http.StatusBadRequest, err.Error(), nil)
		return
	}
	if err := h.store.Dismiss(r.Context(), siteID, body.Fingerprint, body.Reason); err != nil {
		writeError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h handler) undismiss(w http.ResponseWriter, r *http.Request) {
	siteID, ok := pathID(r)
	if !ok {
		writeError(w, r, ErrSiteNotFound)
		return
	}
	if err := h.store.Undismiss(r.Context(), siteID, r.PathValue("fingerprint")); err != nil {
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
		httpjson.Error(ctx, w, http.StatusBadRequest, "the dismissal is not valid", invalid.Fields)
		return
	}
	if errors.Is(err, ErrSiteNotFound) {
		httpjson.Error(ctx, w, http.StatusNotFound, ErrSiteNotFound.Error(), nil)
		return
	}
	slog.ErrorContext(ctx, "dismissal request failed", "method", r.Method, "path", r.URL.Path, "error", err)
	httpjson.Error(ctx, w, http.StatusInternalServerError, "internal error", nil)
}
