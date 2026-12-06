package mcptransport

import (
	"context"
	"encoding/json"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// views is every read tool. Each reads what a dashboard page reads, through
// the API in process.
func (s *server) views() []tool {
	return []tool{
		readTool[struct{}]("status_view", "Outrider's version, and whether Tor is ready for a Tor scan.", s.statusView),
	}
}

// statusView answers the status route's JSON as it is.
func (s *server) statusView(ctx context.Context, _ struct{}) (*mcp.CallToolResult, error) {
	var status json.RawMessage
	if err := s.read(ctx, "/api/v1/status", &status); err != nil {
		return nil, err
	}
	return answer("status_view", status)
}
