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
	return tool{
		name:        name,
		description: description,
		hints:       h,
		schema:      schemaFor[A](),
		handle: func(ctx context.Context, req *mcp.CallToolRequest, args json.RawMessage) (*mcp.CallToolResult, error) {
			a, err := decodeArgs[A](args)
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
// advertises steers a model and gates nothing, so this refuses a field T
// does not have, a value of the wrong type, and anything after the first
// JSON value, rather than run a call that quietly dropped an argument.
func decodeArgs[T any](raw json.RawMessage) (T, error) {
	var v T
	if len(raw) == 0 {
		return v, nil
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
