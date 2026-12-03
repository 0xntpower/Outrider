// Package httpjson is the JSON side of the API's handlers: reading a
// request's body and its path id, and writing an answer or an error. Every
// error answer has the one shape {"error": msg, "fields": {...}}, so a client
// reads all of them alike.
//
// The functions hold no state and are safe for concurrent use.
package httpjson

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
)

// maxBody caps the request body Decode reads.
const maxBody = 1 << 20

// internalErrorBody is the body of the 500 Write sends for a value that does
// not encode. It names nothing of the cause.
var internalErrorBody = []byte(`{"error":"internal error","fields":{}}`)

// errorBody is what Error sends.
type errorBody struct {
	Error  string            `json:"error"`
	Fields map[string]string `json:"fields"`
}

// Decode reads r's body, at most 1 MiB, as one JSON value into v, which must
// be a pointer. It refuses a field v does not have and anything but space
// after the value.
//
// Every error it returns is a short message fit for the client, the answer to
// a body the client got wrong. None carries a Go error's text, so a handler
// sends err.Error() with a 400 as it is.
func Decode(r *http.Request, v any) error {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	switch {
	case err != nil:
		return errors.New("the request body could not be read")
	case len(body) > maxBody:
		return errors.New("the request body is over 1 MiB")
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return decodeError(err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("the request body holds more than one JSON value")
	}
	return nil
}

// decodeError is the client's message for err, an error of
// json.Decoder.Decode. encoding/json gives an unknown field no error type of
// its own, so it falls to the last case with every other body that does not
// fit v.
func decodeError(err error) error {
	if errors.Is(err, io.EOF) {
		return errors.New("the request body is empty")
	}
	if _, ok := errors.AsType[*json.SyntaxError](err); ok || errors.Is(err, io.ErrUnexpectedEOF) {
		return errors.New("the request body is not valid JSON")
	}
	if typeErr, ok := errors.AsType[*json.UnmarshalTypeError](err); ok && typeErr.Field != "" {
		return errors.New("the request body's " + typeErr.Field + " field has the wrong type")
	}
	return errors.New("the request body does not fit this request")
}

// Write sends v as JSON with status. A v that does not encode is a bug in
// the handler, logged at error level and answered with a 500. A failed write
// means the client went away, and is logged at warn level.
func Write(ctx context.Context, w http.ResponseWriter, status int, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		slog.ErrorContext(ctx, "API response not encoded", "error", err)
		status, b = http.StatusInternalServerError, internalErrorBody
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if _, err := w.Write(b); err != nil {
		// The status line has gone out, so the client cannot be told.
		slog.WarnContext(ctx, "API response not written", "error", err)
	}
}

// Error sends {"error": msg, "fields": fields} with status. fields maps a
// request field to what is wrong with it, and nil sends an empty object.
func Error(ctx context.Context, w http.ResponseWriter, status int, msg string, fields map[string]string) {
	if fields == nil {
		fields = map[string]string{}
	}
	Write(ctx, w, status, errorBody{Error: msg, Fields: fields})
}

// InternalError answers r, whose handler failed for a reason of the server's
// own, with a 500 that names nothing of err, and logs err with r's method and
// path at error level. It is the answer to every error a handler has no
// status of its own for.
func InternalError(w http.ResponseWriter, r *http.Request, err error) {
	ctx := r.Context()
	slog.ErrorContext(ctx, "API request failed", "method", r.Method, "path", r.URL.Path, "error", err)
	Error(ctx, w, http.StatusInternalServerError, "internal error", nil)
}

// PathID reads the {id} wildcard of r's path as a record's id. ok is false
// when it is not a positive integer, which no record has as its id, since
// SQLite numbers rows from 1.
func PathID(r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	return id, err == nil && id > 0
}
