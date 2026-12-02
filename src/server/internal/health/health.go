// Package health answers the liveness probe at /healthz.
package health

import (
	"encoding/json"
	"log/slog"
	"net/http"
)

// allowedMethods is the Allow header a 405 carries.
const allowedMethods = "GET, HEAD"

type status struct {
	Status  string `json:"status"`
	Version string `json:"version"`
}

// Handler returns the /healthz handler. GET and HEAD answer 200 with
// {"status":"ok","version":version} as application/json. Any other method
// answers 405 with an Allow header naming GET and HEAD. A 200 means only that
// the process is up and serving HTTP.
//
// The handler is safe for concurrent use.
func Handler(version string) http.Handler {
	body := status{Status: "ok", Version: version}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", allowedMethods)
			http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(body); err != nil {
			// The status line has gone out, so the client cannot be told. A
			// failed write means it went away mid-response.
			slog.WarnContext(r.Context(), "health response not written", "error", err)
		}
	})
}
