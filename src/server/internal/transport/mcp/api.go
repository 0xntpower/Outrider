package mcptransport

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
)

// apiError is the API's refusal of an in-process call, in the API's own
// words.
type apiError struct {
	message string
}

func (e *apiError) Error() string { return e.message }

// send calls the API in process with body as JSON when there is one, and
// answers the body the API wrote. A status of 300 or more is an *apiError:
// the API redirects nowhere, so a redirect is the mux cleaning a path no
// route takes, such as one a dot segment in a fingerprint changed, and never
// the call done.
func (s *server) send(ctx context.Context, method, path string, body any) ([]byte, error) {
	payload := io.Reader(http.NoBody)
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("encode the body of %s %s: %w", method, path, err)
		}
		payload = bytes.NewReader(encoded)
	}
	r, err := http.NewRequestWithContext(ctx, method, path, payload)
	if err != nil {
		return nil, fmt.Errorf("%s %s: %w", method, path, err)
	}
	if body != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	w := &recorder{header: http.Header{}}
	s.deps.API.ServeHTTP(w, r)
	if w.status >= http.StatusMultipleChoices {
		return nil, refusal(w.status, w.body.Bytes())
	}
	return w.body.Bytes(), nil
}

// refusal is the API's error answer as the model reads it: its error
// message, or the status text when it gave none, then each field it named
// with what is wrong with it, by the fields' names.
func refusal(status int, body []byte) *apiError {
	var refused struct {
		Error  string            `json:"error"`
		Fields map[string]string `json:"fields"`
	}
	// A body that is not the API's error shape says no more than its status.
	if json.Unmarshal(body, &refused) != nil {
		refused.Error, refused.Fields = "", nil
	}
	var b strings.Builder
	b.WriteString(cmp.Or(refused.Error, http.StatusText(status)))
	for _, name := range slices.Sorted(maps.Keys(refused.Fields)) {
		b.WriteString(", " + name + ": " + refused.Fields[name])
	}
	return &apiError{message: b.String()}
}

// read asks the API for path and decodes its answer into v.
func (s *server) read(ctx context.Context, path string, v any) error {
	raw, err := s.send(ctx, http.MethodGet, path, nil)
	if err != nil {
		// The API's refusal reaches the model in the API's own words.
		return err
	}
	if err := json.Unmarshal(raw, v); err != nil {
		return fmt.Errorf("decode %s: %w", path, err)
	}
	return nil
}

// recorder is the response of one in-process API call.
type recorder struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (w *recorder) Header() http.Header { return w.header }

func (w *recorder) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
}

func (w *recorder) Write(b []byte) (int, error) {
	w.WriteHeader(http.StatusOK)
	n, err := w.body.Write(b)
	if err != nil {
		return n, fmt.Errorf("record an API answer: %w", err)
	}
	return n, nil
}
