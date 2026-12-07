package mcptransport

import (
	"net/http"
	"testing"
)

func TestRefusalReadsTheAPIsError(t *testing.T) {
	for _, c := range []struct {
		name   string
		status int
		body   string
		want   string
	}{
		{
			"its fields sorted by name", http.StatusBadRequest,
			`{"error":"invalid site","fields":{"b":"is too long","a":"is required"}}`,
			"invalid site, a: is required, b: is too long",
		},
		{"no message, its status text", http.StatusConflict, `{"fields":{"a":"is taken"}}`, "Conflict, a: is taken"},
		{"a body that is not JSON, its status text alone", http.StatusBadGateway, "upstream broke", "Bad Gateway"},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := refusal(c.status, []byte(c.body)).Error(); got != c.want {
				t.Fatalf("refusal(%d, %s) = %q, want %q", c.status, c.body, got, c.want)
			}
		})
	}
}
