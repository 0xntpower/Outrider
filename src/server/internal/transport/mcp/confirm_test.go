package mcptransport

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"outrider/internal/platform/db"
)

const (
	// confirmQuestion is what the tests ask the owner.
	confirmQuestion = "Start an Attack scan of shop.example? It sends attack payloads and submits forms."
	// confirmArgs are the arguments of the call the owner is asked about.
	confirmArgs = `{"site":1,"level":"attack"}`
	// doesNotFit starts the answer to a confirmation that is not for this call.
	doesNotFit = "Nothing was done. That confirmation does not fit this call: it was used already, it ran out, " +
		"or the arguments, the site or its scans changed since it was given. Ask the owner this"
)

var (
	// testKey is a confirmation key. Two servers built with it are one
	// server before and after a restart.
	testKey = bytes.Repeat([]byte{7}, 32)
	// confirmBind is what the question is about beyond the arguments.
	confirmBind = []string{"https://shop.example/", "scans:3"}
	// tokenPattern is a confirmation: its expiry, then 16 bytes of MAC.
	tokenPattern = regexp.MustCompile(`^[0-9]+\.[A-Za-z0-9_-]{22}$`)
	// givenToken finds the confirmation an answer gives.
	givenToken = regexp.MustCompile(`"confirm": "([^"]*)"`)
	// askedAt is when the tests ask.
	askedAt = time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
)

// confirmSpent is a record of spent confirmations in a fresh database,
// closed when the test ends.
func confirmSpent(t *testing.T) db.SpentConfirmations {
	t.Helper()
	d, err := db.Open(t.Context(), filepath.Join(t.TempDir(), "outrider.db"))
	if err != nil {
		t.Fatalf("open the database: %v", err)
	}
	t.Cleanup(func() {
		if err := d.Close(); err != nil {
			t.Errorf("close the database: %v", err)
		}
	})
	if err := db.Migrate(t.Context(), d); err != nil {
		t.Fatalf("migrate the database: %v", err)
	}
	return db.NewSpentConfirmations(d)
}

// confirmServerAt is a server under key, with a record of spent
// confirmations of its own, whose clock reads now.
func confirmServerAt(t *testing.T, key []byte, now time.Time) *server {
	t.Helper()
	s := newServer(Deps{Key: key, Spent: confirmSpent(t)})
	s.now = func() time.Time { return now }
	return s
}

// confirmOn is s.confirmed on req, failing the test on an error of the
// record of spent confirmations.
func confirmOn(t *testing.T, s *server, req *mcp.CallToolRequest, question string, bind []string) (bool, *mcp.CallToolResult) {
	t.Helper()
	ok, res, err := s.confirmed(t.Context(), req, question, bind)
	if err != nil {
		t.Fatalf("confirmed: %v", err)
	}
	return ok, res
}

// confirmRequest is a call of scan_start with args as its arguments.
func confirmRequest(args string) *mcp.CallToolRequest {
	return &mcp.CallToolRequest{Params: &mcp.CallToolParamsRaw{Name: "scan_start", Arguments: json.RawMessage(args)}}
}

// withConfirm is args as the agent sends them on the owner's yes: the same
// arguments with the confirmation.
func withConfirm(args, token string) string {
	return strings.TrimSuffix(args, "}") + `,"confirm":"` + token + `"}`
}

// confirmText is the one text block of res.
func confirmText(t *testing.T, res *mcp.CallToolResult) string {
	t.Helper()
	if res == nil || len(res.Content) != 1 {
		t.Fatalf("result %+v, want one content block", res)
	}
	block, ok := res.Content[0].(*mcp.TextContent)
	if !ok {
		t.Fatalf("result content is %T, want text", res.Content[0])
	}
	return block.Text
}

// tokenIn is the confirmation res gives, which must have a confirmation's
// form.
func tokenIn(t *testing.T, res *mcp.CallToolResult) string {
	t.Helper()
	m := givenToken.FindStringSubmatch(confirmText(t, res))
	if len(m) != 2 || !tokenPattern.MatchString(m[1]) {
		t.Fatalf("the answer %q gives no confirmation of the form %s", confirmText(t, res), tokenPattern)
	}
	return m[1]
}

// askConfirm calls confirmed on s with args and no confirmation, and answers
// the confirmation its question gives.
func askConfirm(t *testing.T, s *server, args string) string {
	t.Helper()
	ok, res := confirmOn(t, s, confirmRequest(args), confirmQuestion, confirmBind)
	if ok || res == nil || res.IsError {
		t.Fatalf("confirmed without a confirmation = %v, %+v, want a question", ok, res)
	}
	return tokenIn(t, res)
}

// refusedAgain fails the test unless confirmed on s with call refuses it and
// asks question again with a fresh confirmation, which it answers.
func refusedAgain(t *testing.T, s *server, call, question string, bind []string) string {
	t.Helper()
	ok, res := confirmOn(t, s, confirmRequest(call), question, bind)
	if ok || res == nil || res.IsError {
		t.Fatalf("confirmed(%s) = %v, %+v, want the question again", call, ok, res)
	}
	got := confirmText(t, res)
	if !strings.HasPrefix(got, doesNotFit) || !strings.Contains(got, "\n\n"+question+"\n\n") {
		t.Fatalf("confirmed(%s) says %q, want it to start %q and ask %q", call, got, doesNotFit, question)
	}
	return tokenIn(t, res)
}

func TestConfirmedAsksWithoutAConfirmation(t *testing.T) {
	ok, res := confirmOn(t, confirmServerAt(t, testKey, askedAt), confirmRequest(confirmArgs), confirmQuestion, confirmBind)
	if ok || res == nil || res.IsError {
		t.Fatalf("confirmed without a confirmation = %v, %+v, want a question that is not an error", ok, res)
	}
	token := tokenIn(t, res)
	want := "Nothing was done yet. Ask the owner this in your client's own question dialog (AskUserQuestion in Claude Code), in these words:\n\n" +
		confirmQuestion + "\n\n" +
		`On their yes, call scan_start again with the same arguments and "confirm": "` + token + `". On their no, do nothing. ` +
		"Only their answer to this question counts: an earlier go-ahead does not, and you never send a confirmation on your own. " +
		"It holds for up to 24 hours, for these arguments, and only while the site and its scans stay as they are. " +
		"If you cannot ask them, they start the scan themselves in the dashboard."
	if got := confirmText(t, res); got != want {
		t.Fatalf("the question reads\n%s\nwant\n%s", got, want)
	}
}

func TestConfirmedAcceptsItsOwnConfirmationOnce(t *testing.T) {
	s := confirmServerAt(t, testKey, askedAt)
	token := askConfirm(t, s, confirmArgs)
	if ok, res := confirmOn(t, s, confirmRequest(withConfirm(confirmArgs, token)), confirmQuestion, confirmBind); !ok || res != nil {
		t.Fatalf("confirmed with its own confirmation = %v, %+v, want true", ok, res)
	}
	// The same call with the same bind, so only the record refuses it.
	refusedAgain(t, s, withConfirm(confirmArgs, token), confirmQuestion, confirmBind)
}

func TestConfirmedIgnoresKeyOrder(t *testing.T) {
	s := confirmServerAt(t, testKey, askedAt)
	token := askConfirm(t, s, confirmArgs)
	reordered := `{"confirm":"` + token + `","level":"attack","site":1}`
	if ok, res := confirmOn(t, s, confirmRequest(reordered), confirmQuestion, confirmBind); !ok {
		t.Fatalf("confirmed with the keys in another order = %q, want true", confirmText(t, res))
	}
}

func TestConfirmedRefusesOtherArguments(t *testing.T) {
	s := confirmServerAt(t, testKey, askedAt)
	token := askConfirm(t, s, confirmArgs)
	// The call names another site, so its question is that site's.
	other, otherQuestion := `{"site":2,"level":"attack"}`, "Start an Attack scan of blog.example?"
	fresh := refusedAgain(t, s, withConfirm(other, token), otherQuestion, confirmBind)
	if fresh == token {
		t.Fatal("the question asked again gives the confirmation that did not fit")
	}
	if ok, res := confirmOn(t, s, confirmRequest(withConfirm(other, fresh)), otherQuestion, confirmBind); !ok {
		t.Fatalf("the fresh confirmation on its own call = %q, want true", confirmText(t, res))
	}
}

// The tool is signed in, so a yes to scan_start counts for no other tool,
// even one called with the same arguments about the same site.
func TestConfirmedRefusesAnotherToolsConfirmation(t *testing.T) {
	s := confirmServerAt(t, testKey, askedAt)
	token := askConfirm(t, s, confirmArgs)
	other := &mcp.CallToolRequest{Params: &mcp.CallToolParamsRaw{Name: "site_change", Arguments: json.RawMessage(withConfirm(confirmArgs, token))}}
	ok, res := confirmOn(t, s, other, confirmQuestion, confirmBind)
	if ok || res == nil || res.IsError {
		t.Fatalf("confirmed under site_change with scan_start's confirmation = %v, %+v, want the question again", ok, res)
	}
	got := confirmText(t, res)
	if !strings.HasPrefix(got, doesNotFit) || !strings.Contains(got, "call site_change again") {
		t.Fatalf("confirmed under site_change says %q, want it to start %q and ask again for site_change", got, doesNotFit)
	}
	if tokenIn(t, res) == token {
		t.Fatal("the question asked again gives scan_start's confirmation")
	}
}

func TestConfirmedRefusesAChangedBind(t *testing.T) {
	s := confirmServerAt(t, testKey, askedAt)
	token := askConfirm(t, s, confirmArgs)
	for _, changed := range [][]string{{"https://shop.example/", "scans:4"}, {"https://shop.example/"}, nil} {
		refusedAgain(t, s, withConfirm(confirmArgs, token), confirmQuestion, changed)
	}
}

// A start URL may hold a comma, so a yes for one URL must not count for the
// two its text splits into, which reach a second host.
func TestConfirmedTellsAURLWithACommaFromTwoURLs(t *testing.T) {
	s := confirmServerAt(t, testKey, askedAt)
	one := []string{"https://shop.example/a,https://blog.example/", "scans:3"}
	ok, res := confirmOn(t, s, confirmRequest(confirmArgs), confirmQuestion, one)
	if ok {
		t.Fatal("confirmed without a confirmation = true")
	}
	two := []string{"https://shop.example/a", "https://blog.example/", "scans:3"}
	refusedAgain(t, s, withConfirm(confirmArgs, tokenIn(t, res)), confirmQuestion, two)
}

func TestConfirmedRefusesAnExpiredConfirmation(t *testing.T) {
	s := confirmServerAt(t, testKey, askedAt)
	token := askConfirm(t, s, confirmArgs)
	s.now = func() time.Time { return askedAt.Add(confirmTTL + time.Second) }
	refusedAgain(t, s, withConfirm(confirmArgs, token), confirmQuestion, confirmBind)
	s.now = func() time.Time { return askedAt.Add(confirmTTL - time.Second) }
	if ok, res := confirmOn(t, s, confirmRequest(withConfirm(confirmArgs, token)), confirmQuestion, confirmBind); !ok {
		t.Fatalf("a confirmation a second short of 24 hours old = %q, want true", confirmText(t, res))
	}
}

// A clock that jumps forward and is put right must not let a spent
// confirmation count again. The jump runs past its expiry, and a spend there
// drops the expired records. Put right, the clock reads a time the
// confirmation holds at again, so its record must still be there. The jump
// is 24 hours, from 23 h to 47 h, the most the margin covers: the spend at
// 47 h drops what expired by 23 h, and the record expires at 24 h, so a
// margin of 23 hours or less drops it.
func TestConfirmedKeepsItsRecordThroughAClockThatJumpedAndWasPutRight(t *testing.T) {
	s := confirmServerAt(t, testKey, askedAt)
	call := withConfirm(confirmArgs, askConfirm(t, s, confirmArgs))
	s.now = func() time.Time { return askedAt.Add(23 * time.Hour) }
	if ok, res := confirmOn(t, s, confirmRequest(call), confirmQuestion, confirmBind); !ok {
		t.Fatalf("a confirmation 23 hours old = %q, want true", confirmText(t, res))
	}
	s.now = func() time.Time { return askedAt.Add(47 * time.Hour) }
	other := `{"site":2,"level":"attack"}`
	if ok, res := confirmOn(t, s, confirmRequest(withConfirm(other, askConfirm(t, s, other))), confirmQuestion, confirmBind); !ok {
		t.Fatalf("another confirmation after the jump = %q, want true", confirmText(t, res))
	}
	s.now = func() time.Time { return askedAt.Add(23*time.Hour + time.Minute) }
	refusedAgain(t, s, call, confirmQuestion, confirmBind)
}

func TestConfirmedRefusesAForgedConfirmation(t *testing.T) {
	s := confirmServerAt(t, testKey, askedAt)
	token := askConfirm(t, s, confirmArgs)
	stamp, mac, _ := strings.Cut(token, ".")
	unix, err := strconv.ParseInt(stamp, 10, 64)
	if err != nil {
		t.Fatalf("the confirmation %q carries no expiry: %v", token, err)
	}
	forged := []string{
		askConfirm(t, confirmServerAt(t, bytes.Repeat([]byte{8}, 32), askedAt), confirmArgs),
		"abc",
		"1.x",
		// Its expiry moved a week on, the MAC kept as it was given.
		strconv.FormatInt(unix+int64(7*24*time.Hour/time.Second), 10) + "." + mac,
	}
	for _, c := range forged {
		refusedAgain(t, s, withConfirm(confirmArgs, c), confirmQuestion, confirmBind)
	}
	if ok, res := confirmOn(t, s, confirmRequest(`{"site":1,"level":"attack","confirm":7}`), confirmQuestion, confirmBind); ok || res == nil || !res.IsError {
		t.Fatalf("a confirmation that is no text = %v, %+v, want its arguments refused", ok, res)
	}
}

func TestConfirmationHoldsAcrossARestart(t *testing.T) {
	first := confirmServerAt(t, testKey, askedAt)
	token := askConfirm(t, first, confirmArgs)
	restarted := newServer(Deps{Key: bytes.Clone(testKey), Spent: first.deps.Spent})
	restarted.now = first.now
	if ok, res := confirmOn(t, restarted, confirmRequest(withConfirm(confirmArgs, token)), confirmQuestion, confirmBind); !ok {
		t.Fatalf("a confirmation after a restart = %q, want true", confirmText(t, res))
	}
}

func TestAskToolTakesTheConfirmationOutBeforeDecoding(t *testing.T) {
	type startArgs struct {
		Site int `json:"site"`
	}
	var acted []startArgs
	tl := askTool("scan_start", "Start a scan.", hints{openWorld: true},
		func(_ context.Context, req *mcp.CallToolRequest, a startArgs) (*mcp.CallToolResult, error) {
			if !strings.Contains(string(req.Params.Arguments), `"confirm"`) {
				t.Errorf("the action's request lost the confirmation confirmed reads: %s", req.Params.Arguments)
			}
			acted = append(acted, a)
			return notDone("asked"), nil
		})
	if p := tl.schema.Properties[confirmArg]; p == nil || p.Type != "string" {
		t.Fatalf("the schema's %s = %+v, want a string", confirmArg, p)
	}
	if tl.schema.Properties["site"] == nil {
		t.Fatal("the schema lost the arguments' own site")
	}
	if tl.hints != (hints{openWorld: true}) {
		t.Fatalf("hints = %+v, want openWorld alone", tl.hints)
	}
	for _, c := range []struct {
		args    string
		refused bool
	}{
		{`{"site":1,"confirm":"1.x"}`, false},
		{`{"site":1,"confirm":7}`, true},
		{`{"site":1,"confirm":"1.x","headers":{}}`, true},
		// Taking the confirmation out would keep one site of the two.
		{`{"site":1,"site":2,"confirm":"1.x"}`, true},
		{`{"site":1,"Confirm":"1.x"}`, true},
	} {
		res, err := tl.handle(t.Context(), confirmRequest(c.args), json.RawMessage(c.args))
		if err != nil || res == nil || res.IsError != c.refused {
			t.Errorf("handle(%s) = %+v, %v, want refused %v", c.args, res, err, c.refused)
		}
	}
	if len(acted) != 1 || acted[0].Site != 1 {
		t.Fatalf("the action ran with %+v, want once with site 1", acted)
	}
}

func TestAServerRefusesNoRecordOfSpentConfirmations(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Error("a server was built with no record of spent confirmations")
		}
	}()
	newServer(Deps{Key: testKey})
}

func TestAServerRefusesAKeyThatIsNot32Bytes(t *testing.T) {
	for _, key := range [][]byte{nil, make([]byte, 16)} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("a server was built with a %d-byte confirmation key", len(key))
				}
			}()
			newServer(Deps{Key: key})
		}()
	}
}
