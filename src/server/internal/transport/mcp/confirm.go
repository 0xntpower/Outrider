package mcptransport

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// An Attack start waits for the owner's yes. The call does nothing and
// answers with the question and a confirmation signed over the tool, the
// call's arguments and what the question is about. The agent asks the owner
// in its client's own question dialog, which reaches them wherever they
// follow the session, and calls again with the confirmation.
//
// Outrider cannot tell who answered: the yes is the agent's word for the
// owner's. What it does hold the agent to is that the yes was given for this
// call, unchanged, within a day, and counts once.

const (
	// confirmArg is the argument a call carries Outrider's confirmation in.
	confirmArg = "confirm"
	// confirmTTL is how long a confirmation holds, long enough for an owner
	// away from their desk to answer.
	confirmTTL = 24 * time.Hour
	// confirmMACLen is how much of the keyed digest a confirmation carries:
	// 128 bits no one guesses, in a text short enough for an agent to send
	// back whole.
	confirmMACLen = 16
)

// confirmed reports whether this call carries the owner's yes for a call
// like it, with the same arguments and the same bind, unused. When it does,
// the yes is recorded as used in deps.Spent before the call acts on it, so it
// counts for this call alone, whatever happens after: an action that then
// fails costs one more question. When it does not, the result is the
// question to put to the owner with a fresh confirmation. An error is a
// failure of the record.
//
// bind is what the question is about beyond the call's arguments, read again
// on the call that brings the confirmation, so a yes counts only while that
// is the same. The record outlives a restart, so a yes is spent even when
// what it binds returns to what it was, as a site's largest scan id does when
// its newest scan is deleted.
func (s *server) confirmed(ctx context.Context, req *mcp.CallToolRequest, question string, bind []string) (bool, *mcp.CallToolResult, error) {
	rest, given, err := splitConfirm(req.Params.Arguments)
	if err != nil {
		return false, failure(err.Error()), nil
	}
	tool, call, now := req.Params.Name, callDigest(rest, bind), s.now()
	lead := "Nothing was done yet."
	if given != "" {
		if expires, mac, ok := s.signer.verify(given, tool, call, now); ok {
			// A record goes confirmTTL after its confirmation expires, not at
			// once. A clock that jumps forward and is put right would otherwise
			// drop the record of a confirmation that holds again, which would
			// then count twice. A jump of up to confirmTTL drops no record of a
			// confirmation that still holds.
			fresh, err := s.deps.Spent.Spend(ctx, mac, expires, now.Add(-confirmTTL))
			if err != nil {
				return false, nil, fmt.Errorf("record the confirmation as used: %w", err)
			}
			if fresh {
				return true, nil, nil
			}
		}
		lead = "Nothing was done. That confirmation does not fit this call: it was used already, it ran out, " +
			"or the arguments, the site or its scans changed since it was given."
	}
	token := s.signer.sign(tool, call, now.Add(confirmTTL))
	return false, notDone(lead + " Ask the owner this in your client's own question dialog (AskUserQuestion in Claude Code), in these words:\n\n" +
		question + "\n\n" +
		"On their yes, call " + tool + " again with the same arguments and \"" + confirmArg + "\": \"" + token + "\". On their no, do nothing. " +
		"Only their answer to this question counts: an earlier go-ahead does not, and you never send a confirmation on your own. " +
		"It holds for up to 24 hours, for these arguments, and only while the site and its scans stay as they are. " +
		"If you cannot ask them, they start the scan themselves in the dashboard."), nil
}

// askTool is actTool for an action that can wait for the owner's yes: its
// schema gains "confirm", and the confirmation is taken out of the
// arguments before they decode into A. The keys are checked first, as they
// came: taking the confirmation out goes through a map, which keeps one of
// two keys given twice. The action still gets the whole request, which
// confirmed reads the confirmation from.
func askTool[A any](name, description string, h hints, act func(ctx context.Context, req *mcp.CallToolRequest, a A) (*mcp.CallToolResult, error)) tool {
	t := actTool(name, description, h, act)
	t.schema.Properties[confirmArg] = &jsonschema.Schema{
		Type:        "string",
		Description: "the confirmation Outrider gave with its question, sent back only once the owner said yes to that question",
	}
	decode := t.handle
	t.handle = func(ctx context.Context, req *mcp.CallToolRequest, args json.RawMessage) (*mcp.CallToolResult, error) {
		if len(args) > 0 {
			if err := checkKeys(args, t.schema.Properties); err != nil {
				return failure(err.Error()), nil
			}
		}
		rest, _, err := splitConfirm(args)
		if err != nil {
			return failure(err.Error()), nil
		}
		return decode(ctx, req, rest)
	}
	return t
}

// splitConfirm takes the confirmation out of a call's arguments, answering
// the rest, which the action decodes and the confirmation is signed over,
// and the confirmation, empty when the call carries none.
func splitConfirm(args json.RawMessage) (json.RawMessage, string, error) {
	if len(args) == 0 {
		return args, "", nil
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(args, &fields); err != nil {
		return nil, "", fmt.Errorf("invalid arguments: %w", err)
	}
	raw, ok := fields[confirmArg]
	if !ok {
		return args, "", nil
	}
	var given string
	if json.Unmarshal(raw, &given) != nil {
		return nil, "", errors.New("invalid arguments: " + confirmArg + " is the text Outrider gave with its question")
	}
	delete(fields, confirmArg)
	rest, err := json.Marshal(fields)
	if err != nil {
		return nil, "", fmt.Errorf("invalid arguments: %w", err)
	}
	return rest, given, nil
}

// signer signs and checks confirmations under the server's confirmation key,
// which the database keeps, so a yes given before a restart counts after it.
type signer struct{ key secretKey }

// secretKey is the confirmation key, redacted on the type (HRG 10.3): every
// fmt verb, slog handler and text or JSON encoding gives [redacted], so a
// Deps printed or logged whole never carries it. hmac takes it as the []byte
// it is. A struct that holds it in an unexported field, as signer and server
// do, is printed by reflection that no method of the field reaches, so
// neither is ever printed or logged whole.
type secretKey []byte

// String returns [redacted].
func (secretKey) String() string { return "[redacted]" }

// Format prints String under every verb, %#v and %x included, so no fmt
// verb reaches the bytes.
func (k secretKey) Format(f fmt.State, verb rune) {
	fmt.Fprintf(f, fmt.FormatString(f, verb), k.String())
}

// LogValue logs String.
func (k secretKey) LogValue() slog.Value { return slog.StringValue(k.String()) }

// MarshalText encodes String, which slog's JSON handler reaches for a key
// inside a Deps it logs, where LogValue is not asked.
func (k secretKey) MarshalText() ([]byte, error) { return []byte(k.String()), nil }

// callDigest names a call by its arguments and what its question bound, in
// that order, so a bound value changes the name and an unbound call keeps the
// name its arguments alone give it. Each bound value is quoted, since a start
// URL may hold a comma: joined bare, one URL and the two its text splits into
// would name one call.
func callDigest(args json.RawMessage, bind []string) string {
	d := digest(args)
	if len(bind) > 0 {
		quoted := make([]string, 0, len(bind))
		for _, b := range bind {
			quoted = append(quoted, strconv.Quote(b))
		}
		d += "+" + strings.Join(quoted, ",")
	}
	return d
}

// sign is the confirmation of a call of tool, named by callDigest, good
// until expires: the expiry and a keyed digest over all three. It names no
// call itself. Outrider reads that from the call that carries it.
func (s signer) sign(tool, call string, expires time.Time) string {
	stamp := strconv.FormatInt(expires.Unix(), 10)
	mac := hmac.New(sha256.New, s.key)
	// A hash's Write never returns an error.
	mac.Write([]byte(strings.Join([]string{tool, call, stamp}, "\n")))
	return stamp + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil)[:confirmMACLen])
}

// verify reports whether given was signed here for a call of tool, named by
// callDigest, and has not run out, with its expiry and its MAC, which names
// it in the record of spent confirmations.
func (s signer) verify(given, tool, call string, now time.Time) (time.Time, string, bool) {
	stamp, mac, ok := strings.Cut(given, ".")
	if !ok {
		return time.Time{}, "", false
	}
	// A stamp that is no number was not signed here, and is refused as one
	// that ran out is.
	unix, err := strconv.ParseInt(stamp, 10, 64)
	expires := time.Unix(unix, 0)
	if err != nil || !now.Before(expires) || !hmac.Equal([]byte(s.sign(tool, call, expires)), []byte(given)) {
		return time.Time{}, "", false
	}
	return expires, mac, true
}

// digest names a call's arguments by their content, whatever order a
// client writes their keys in. Numbers keep their text, since as float64 two
// integers past 2^53 would name one call.
func digest(args json.RawMessage) string {
	canonical := []byte(args)
	dec := json.NewDecoder(bytes.NewReader(args))
	dec.UseNumber()
	var v any // any: the arguments are decoded only to write them back in key order
	if dec.Decode(&v) == nil && !dec.More() {
		if b, err := json.Marshal(v); err == nil {
			canonical = b
		}
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:])
}
