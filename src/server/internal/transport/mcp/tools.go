package mcptransport

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// hints say what calling a tool does, for a client that decides how
// carefully to call it: MCP's tool annotations.
type hints struct {
	// readOnly: the call changes nothing.
	readOnly bool
	// destructive: the call may end or discard something, for good.
	destructive bool
	// idempotent: repeating the call with the same arguments does nothing
	// beyond the first.
	idempotent bool
	// openWorld: the call reaches beyond Outrider's own records, as a scan
	// reaches a site.
	openWorld bool
}

// tool is one capability an agent calls. handle decodes its own arguments
// and answers a result: a value, or a refusal with its reason.
type tool struct {
	name, description string
	hints             hints
	schema            *jsonschema.Schema
	handle            func(ctx context.Context, req *mcp.CallToolRequest, args json.RawMessage) (*mcp.CallToolResult, error)
}

// describe is the tool as MCP advertises it.
func (t tool) describe() *mcp.Tool {
	return &mcp.Tool{
		Name:        t.name,
		Description: t.description,
		InputSchema: t.schema,
		Meta:        mcp.Meta{"anthropic/maxResultSizeChars": maxResultChars},
		Annotations: &mcp.ToolAnnotations{
			ReadOnlyHint:    t.hints.readOnly,
			DestructiveHint: new(t.hints.destructive),
			IdempotentHint:  t.hints.idempotent,
			OpenWorldHint:   new(t.hints.openWorld),
		},
	}
}

// readTool is a tool that only reads, its arguments decoded into A at the
// boundary before view runs.
func readTool[A any](name, description string, view func(ctx context.Context, a A) (*mcp.CallToolResult, error)) tool {
	return actTool(name, description, hints{readOnly: true, idempotent: true},
		func(ctx context.Context, _ *mcp.CallToolRequest, a A) (*mcp.CallToolResult, error) {
			return view(ctx, a)
		})
}

// actTool is an action under name, its arguments decoded into A at the
// boundary before act runs.
func actTool[A any](name, description string, h hints, act func(ctx context.Context, req *mcp.CallToolRequest, a A) (*mcp.CallToolResult, error)) tool {
	schema := schemaFor[A]()
	return tool{
		name:        name,
		description: description,
		hints:       h,
		schema:      schema,
		handle: func(ctx context.Context, req *mcp.CallToolRequest, args json.RawMessage) (*mcp.CallToolResult, error) {
			a, err := decodeArgs[A](args, schema.Properties)
			if err != nil {
				return failure(err.Error()), nil
			}
			return act(ctx, req, a)
		},
	}
}

// schemaFor reflects T into the JSON Schema a tool advertises for its
// arguments. It panics on a type it cannot reflect, a wiring fault caught at
// the server's start.
func schemaFor[T any]() *jsonschema.Schema {
	s, err := jsonschema.For[T](nil)
	if err != nil {
		panic(fmt.Sprintf("schemaFor[%T]: %v", *new(T), err))
	}
	return s
}

// decodeArgs decodes a tool's arguments into T strictly. The schema a tool
// advertises steers a model and gates nothing, so this refuses a key that is
// not exactly one of props, the properties of T's schema, a key given twice,
// a value of the wrong type, and anything after the first JSON value, rather
// than run a call that quietly dropped or swapped an argument.
func decodeArgs[T any](raw json.RawMessage, props map[string]*jsonschema.Schema) (T, error) {
	var v T
	if len(raw) == 0 {
		return v, nil
	}
	if err := checkKeys(raw, props); err != nil {
		return v, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&v); err != nil {
		return v, fmt.Errorf("invalid arguments: %w", err)
	}
	// Decode reads one value and leaves the rest unread, so the stream must
	// be spent: a second decode ends in EOF and nothing else.
	var tail json.RawMessage
	if err := dec.Decode(&tail); !errors.Is(err, io.EOF) {
		var zero T
		return zero, errors.New("invalid arguments: unexpected data after the first JSON value")
	}
	return v, nil
}

// checkKeys refuses arguments whose object holds a key that is not exactly
// one of props, or a key given twice, naming it. encoding/json matches keys
// without regard to case and lets the last of two win, so "Route" beside
// "route" decodes to whichever comes last, while a confirmation's digest
// keeps both keys and so names the pair in either order. A key given twice
// is as ambiguous. Arguments that are not an object are left to the decoder.
//
// It checks the top-level keys alone, which is all any tool takes now. An
// argument whose value is an object would reach the decoder unchecked, which
// refuses an unknown key in it but matches its keys without regard to case
// and lets the last of two win, so a tool that takes one must check those
// keys too.
func checkKeys(raw json.RawMessage, props map[string]*jsonschema.Schema) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	first, err := dec.Token()
	if err != nil {
		return fmt.Errorf("invalid arguments: %w", err)
	}
	if first != json.Delim('{') {
		return nil
	}
	seen := make(map[string]bool, len(props))
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return fmt.Errorf("invalid arguments: %w", err)
		}
		key, ok := tok.(string)
		if !ok {
			return fmt.Errorf("invalid arguments: %v where a key belongs", tok)
		}
		switch {
		case props[key] == nil:
			return fmt.Errorf("invalid arguments: %q is not an argument this tool takes", key)
		case seen[key]:
			return fmt.Errorf("invalid arguments: %q is given twice", key)
		}
		seen[key] = true
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return fmt.Errorf("invalid arguments: %q: %w", key, err)
		}
	}
	return nil
}
