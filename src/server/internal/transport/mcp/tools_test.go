package mcptransport

import (
	"encoding/json"
	"testing"
)

func TestDecodeArgsIsStrict(t *testing.T) {
	type siteArgs struct {
		Site int `json:"site"`
	}
	for _, c := range []struct {
		raw  string
		want int
		ok   bool
	}{
		{"", 0, true},
		{`{"site":1}`, 1, true},
		{`{"site":1,"headers":{}}`, 0, false},
		{`{"site":"1"}`, 0, false},
		{`{"site":1} {"site":2}`, 0, false},
		// encoding/json would take either as site.
		{`{"Site":1}`, 0, false},
		{`{"site":1,"site":2}`, 0, false},
		{`null`, 0, true},
		{`[1]`, 0, false},
	} {
		got, err := decodeArgs[siteArgs](json.RawMessage(c.raw), schemaFor[siteArgs]().Properties)
		if (err == nil) != c.ok || (c.ok && got.Site != c.want) {
			t.Errorf("decodeArgs(%s) = %+v, %v, want site %d and ok %v", c.raw, got, err, c.want, c.ok)
		}
	}
}
