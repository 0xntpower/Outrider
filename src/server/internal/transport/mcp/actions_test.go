package mcptransport_test

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"outrider/internal/scan"
	"outrider/internal/scanner/job"
	"outrider/internal/site"
)

const (
	// actFingerprint is a finding's fingerprint as findings_view gives it.
	actFingerprint = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
	// actQuestion is what an Attack start of actShop through Tor asks.
	actQuestion = "Start an Attack scan of Shop through Tor? It sends attack payloads to api.shop.example, shop.example."
	// actNoFit starts the answer to a confirmation that does not fit.
	actNoFit = "Nothing was done. That confirmation does not fit this call"
)

var (
	// actShop is the site the action tests act on: two start URLs on two
	// hosts.
	actShop = site.Site{
		ID: 3, Name: "Shop", URLs: []string{"https://api.shop.example/", "https://shop.example/"},
		Hosts: []string{"api.shop.example", "shop.example"}, CreatedAt: time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC),
	}
	// actBlog is another site, with a question of its own.
	actBlog = site.Site{
		ID: 4, Name: "Blog", URLs: []string{"https://blog.example/"},
		Hosts: []string{"blog.example"}, CreatedAt: time.Date(2026, 12, 2, 9, 0, 0, 0, time.UTC),
	}
	// actQueuedAt is when the fake queues every scan, and when the tests ask.
	actQueuedAt = time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	// actToken finds the confirmation an answer gives.
	actToken = regexp.MustCompile(`"confirm": "([^"]*)"`)
)

// actScan is a queued scan of st at level through route, as the fake starts
// one.
func actScan(id int64, st *site.Site, level job.Level, route scan.Route) scan.Scan {
	return scan.Scan{
		ID: id, SiteID: st.ID, Level: level, Route: route, URLs: st.URLs, Hosts: st.Hosts,
		Status: scan.Queued, QueuedAt: actQueuedAt, Runs: []scan.Run{},
	}
}

// actFake is a fake API that keeps sites and their scans as the real one
// does: a start adds a queued scan with the next id, newest first.
//
// Safe for concurrent use: the MCP server's request goroutines call it while
// the test edits and reads it. onList and beforeStart are set before it
// serves and never after.
type actFake struct {
	*fakeAPI
	mu    sync.Mutex
	sites map[int64]site.Site
	scans map[int64][]scan.Scan
	next  int64
	// onList runs after each read of a site's scans, and beforeStart as
	// each start arrives, before it adds its scan.
	onList, beforeStart func()
	// startStatus, when set, is what every start answers, with an error and
	// no scan.
	startStatus int
}

// newActFake is a fake that holds actShop, with scans 5 and 2, and actBlog,
// with none. The next scan it starts is 6.
func newActFake(t *testing.T) *actFake {
	t.Helper()
	f := &actFake{
		fakeAPI: newFakeAPI(t),
		sites:   map[int64]site.Site{actShop.ID: actShop, actBlog.ID: actBlog},
		scans: map[int64][]scan.Scan{actShop.ID: {
			actScan(5, &actShop, job.Safe, scan.RouteDirect), actScan(2, &actShop, job.Safe, scan.RouteDirect),
		}},
		next: 6,
	}
	f.handle("GET /api/v1/sites/{id}", f.getSite)
	f.handle("GET /api/v1/sites/{id}/scans", f.listScans)
	f.handle("POST /api/v1/sites/{id}/scans", f.startScan)
	f.handle("DELETE /api/v1/scans/{id}", f.deleteScan)
	return f
}

func (f *actFake) getSite(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	st, ok := f.sites[f.pathID(r)]
	f.mu.Unlock()
	if !ok {
		f.reply(w, http.StatusNotFound, map[string]string{"error": "no such site"})
		return
	}
	f.reply(w, http.StatusOK, st)
}

func (f *actFake) listScans(w http.ResponseWriter, r *http.Request) {
	scans := f.listed(f.pathID(r))
	if f.onList != nil {
		f.onList()
	}
	f.reply(w, http.StatusOK, scans)
}

func (f *actFake) startScan(w http.ResponseWriter, r *http.Request) {
	if f.beforeStart != nil {
		f.beforeStart()
	}
	if f.startStatus != 0 {
		f.reply(w, f.startStatus, map[string]string{"error": "the scan could not be queued"})
		return
	}
	var body struct {
		Level string `json:"level"`
		Route string `json:"route"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		f.t.Errorf("decode a start: %v", err)
	}
	level, err := job.ParseLevel(body.Level)
	if err != nil {
		f.t.Errorf("a start's level: %v", err)
	}
	// scan_start always names the route, so the fake takes no default.
	route, err := scan.ParseRoute(body.Route)
	if err != nil {
		f.t.Errorf("a start's route: %v", err)
	}
	id := f.pathID(r)
	f.mu.Lock()
	st := f.sites[id]
	started := actScan(f.next, &st, level, route)
	f.next++
	f.scans[id] = append([]scan.Scan{started}, f.scans[id]...)
	f.mu.Unlock()
	f.reply(w, http.StatusCreated, started)
}

// deleteScan deletes the scan, as the API deletes one that has ended.
func (f *actFake) deleteScan(w http.ResponseWriter, r *http.Request) {
	id := f.pathID(r)
	f.mu.Lock()
	for siteID, scans := range f.scans {
		f.scans[siteID] = slices.DeleteFunc(scans, func(sc scan.Scan) bool { return sc.ID == id })
	}
	f.mu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}

// pathID is the site or scan id in r's path.
func (f *actFake) pathID(r *http.Request) int64 {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		f.t.Errorf("the path %s names no id: %v", r.URL.Path, err)
	}
	return id
}

// reply writes v as JSON with status.
func (f *actFake) reply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		f.t.Errorf("reply %d: %v", status, err)
	}
}

// listed is the site's scans, newest first.
func (f *actFake) listed(id int64) []scan.Scan {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]scan.Scan{}, f.scans[id]...)
}

// setSite replaces the site with st's id, as an edit in the dashboard does.
func (f *actFake) setSite(st site.Site) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sites[st.ID] = st
}

// actStarts is every scan start api was sent.
func actStarts(api *fakeAPI) []apiRequest {
	var starts []apiRequest
	for _, r := range api.requests() {
		if r.method == http.MethodPost && strings.HasSuffix(r.path, "/scans") {
			starts = append(starts, r)
		}
	}
	return starts
}

// actAttack is the arguments of an Attack start of the site through Tor,
// with the confirmation when there is one.
func actAttack(siteID int64, confirm string) map[string]any {
	args := map[string]any{"site": siteID, "level": "attack", "route": "tor"}
	if confirm != "" {
		args["confirm"] = confirm
	}
	return args
}

// actAsked is the confirmation res gives with question. res must ask it and
// not be an error.
func actAsked(t *testing.T, res *mcp.CallToolResult, question string) string {
	t.Helper()
	got := viewAnswer(t, res)
	if !strings.Contains(got, "\n\n"+question+"\n\n") {
		t.Fatalf("the answer %q does not ask %q", got, question)
	}
	m := actToken.FindStringSubmatch(got)
	if len(m) != 2 {
		t.Fatalf("the answer %q gives no confirmation", got)
	}
	return m[1]
}

// actAskedAgain fails the test unless res refuses the confirmation it was
// sent and asks question again.
func actAskedAgain(t *testing.T, res *mcp.CallToolResult, question string) {
	t.Helper()
	if got := viewAnswer(t, res); !strings.HasPrefix(got, actNoFit) {
		t.Fatalf("the answer %q does not start %q", got, actNoFit)
	}
	actAsked(t, res, question)
}

// actStarted fails the test unless res is the start of want, with how to
// follow it.
func actStarted(t *testing.T, res *mcp.CallToolResult, want scan.Scan) {
	t.Helper()
	n := strconv.FormatInt(want.ID, 10)
	follow := `scans_view {"scan": ` + n + `} until it has ended, then findings_view {"scan": ` + n + `}`
	expected := apiJSON(t, struct {
		Scan   scan.Scan `json:"scan"`
		Follow string    `json:"follow"`
	}{want, follow})
	if got := viewAnswer(t, res); got != expected {
		t.Fatalf("scan_start answered\n%s\nwant\n%s", got, expected)
	}
}

func TestTheActionToolsDescribeThemselves(t *testing.T) {
	want := map[string]struct {
		description                                  string
		readOnly, destructive, idempotent, openWorld bool
	}{
		"site_change": {
			description: "create a site from name and urls, update a site's name and urls, or delete a site with all its scans and findings.",
			destructive: true,
		},
		"scan_start": {
			description: "Start a scan of a site, safe unless level is attack, direct unless route is tor. A safe scan starts at once. " +
				"An attack scan waits for the owner's yes: the first call answers the question to ask them. " +
				"It takes no session: a scan behind a login is started in the dashboard.",
			openWorld: true,
		},
		"scan_act": {
			description: "cancel a queued or running scan, which ends once its scanners stop, or delete a scan that has ended.",
			destructive: true,
		},
		"finding_act": {
			description: "dismiss a finding on a site by its fingerprint, with an optional reason, which hides it in every scan of the site, or restore it.",
			idempotent:  true,
		},
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	list, err := connect(t, newFakeAPI(t)).ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("list the tools: %v", err)
	}
	for _, name := range slices.Sorted(maps.Keys(want)) {
		w := want[name]
		i := slices.IndexFunc(list.Tools, func(tool *mcp.Tool) bool { return tool.Name == name })
		if i < 0 {
			t.Errorf("the server lists no %s", name)
			continue
		}
		got := list.Tools[i]
		if got.Description != w.description {
			t.Errorf("%s describes itself as %q, want %q", name, got.Description, w.description)
		}
		a := got.Annotations
		if a == nil || a.DestructiveHint == nil || a.OpenWorldHint == nil ||
			a.ReadOnlyHint != w.readOnly || *a.DestructiveHint != w.destructive || a.IdempotentHint != w.idempotent || *a.OpenWorldHint != w.openWorld {
			t.Errorf("%s is annotated %+v, want %+v", name, a, w)
		}
	}
}

func TestSiteChangeCreatesUpdatesDeletes(t *testing.T) {
	api := newFakeAPI(t)
	renamed := actShop
	renamed.Name = "Shop staging"
	api.answer("POST /api/v1/sites", http.StatusCreated, apiJSON(t, actShop))
	api.answer("PUT /api/v1/sites/3", http.StatusOK, apiJSON(t, renamed))
	api.answer("DELETE /api/v1/sites/3", http.StatusNoContent, "")
	session := connect(t, api)

	created := callTool(t, session, "site_change", map[string]any{"action": "create", "name": "Shop", "urls": actShop.URLs})
	if got, want := viewAnswer(t, created), apiJSON(t, actShop); got != want {
		t.Errorf("create answered %s, want the site %s", got, want)
	}
	updated := callTool(t, session, "site_change", map[string]any{"action": "update", "site": 3, "name": "Shop staging", "urls": actShop.URLs})
	if got, want := viewAnswer(t, updated), apiJSON(t, renamed); got != want {
		t.Errorf("update answered %s, want the site %s", got, want)
	}
	deleted := callTool(t, session, "site_change", map[string]any{"action": "delete", "site": 3})
	if got, want := viewAnswer(t, deleted), `{"done":"Deleted site 3 with its scans and findings."}`; got != want {
		t.Errorf("delete answered %s, want %s", got, want)
	}

	urls := `"urls":["https://api.shop.example/","https://shop.example/"]`
	want := []apiRequest{
		{method: http.MethodPost, path: "/api/v1/sites", body: `{"name":"Shop",` + urls + `}`},
		{method: http.MethodPut, path: "/api/v1/sites/3", body: `{"name":"Shop staging",` + urls + `}`},
		{method: http.MethodDelete, path: "/api/v1/sites/3"},
	}
	if got := api.requests(); !slices.Equal(got, want) {
		t.Fatalf("the API saw\n%+v\nwant\n%+v", got, want)
	}
}

func TestSiteChangeRefusalNamesTheFields(t *testing.T) {
	api := newFakeAPI(t)
	api.answer("POST /api/v1/sites", http.StatusBadRequest, `{"error":"the site is not valid","fields":{"urls[0]":"not a URL"}}`)
	res := callTool(t, connect(t, api), "site_change", map[string]any{"action": "create", "name": "Shop", "urls": []string{"shop"}})
	if got := viewRefusal(t, res); !strings.Contains(got, "urls[0]: not a URL") {
		t.Fatalf("site_change refused with %q, want the field urls[0] and what is wrong with it", got)
	}
}

func TestActionsRefuseUnknownActions(t *testing.T) {
	api := newFakeAPI(t)
	session := connect(t, api)
	for _, c := range []struct {
		tool     string
		args     map[string]any
		accepted string
	}{
		{"site_change", map[string]any{"action": "rename", "site": 3, "name": "Shop"}, "create, update or delete"},
		{"scan_act", map[string]any{"action": "pause", "scan": 7}, "cancel or delete"},
		{"finding_act", map[string]any{"action": "hide", "site": 3, "fingerprint": actFingerprint}, "dismiss or restore"},
	} {
		if got := viewRefusal(t, callTool(t, session, c.tool, c.args)); !strings.Contains(got, c.accepted) {
			t.Errorf("%s(%v) says %q, want the actions it takes: %s", c.tool, c.args, got, c.accepted)
		}
	}
	noRequests(t, api)
}

func TestActionsRefuseArgumentsTheirActionDoesNotTake(t *testing.T) {
	api := newFakeAPI(t)
	session := connect(t, api)
	for _, c := range []struct {
		tool, why string
		args      map[string]any
	}{
		{"site_change", "takes no site", map[string]any{"action": "create", "site": 3, "name": "Shop", "urls": actShop.URLs}},
		{"site_change", "name the site", map[string]any{"action": "update", "name": "Shop", "urls": actShop.URLs}},
		{"site_change", "name the site", map[string]any{"action": "delete"}},
		{"site_change", "without name or urls", map[string]any{"action": "delete", "site": 3, "urls": actShop.URLs}},
		{"finding_act", "fingerprint", map[string]any{"action": "dismiss", "site": 3}},
		{"finding_act", "restore takes none", map[string]any{"action": "restore", "site": 3, "fingerprint": actFingerprint, "reason": "noise"}},
	} {
		if got := viewRefusal(t, callTool(t, session, c.tool, c.args)); !strings.Contains(got, c.why) {
			t.Errorf("%s(%v) says %q, want %q", c.tool, c.args, got, c.why)
		}
	}
	noRequests(t, api)
}

func TestScanStartSafeStartsAtOnce(t *testing.T) {
	f := newActFake(t)
	res := callTool(t, connect(t, f), "scan_start", map[string]any{"site": 3})
	actStarted(t, res, actScan(6, &actShop, job.Safe, scan.RouteDirect))
	want := []apiRequest{{method: http.MethodPost, path: "/api/v1/sites/3/scans", body: `{"level":"safe","route":"direct"}`}}
	if got := f.requests(); !slices.Equal(got, want) {
		t.Fatalf("the API saw %+v, want the start alone %+v", got, want)
	}
}

func TestScanStartSendsTheRoute(t *testing.T) {
	f := newActFake(t)
	viewAnswer(t, callTool(t, connect(t, f), "scan_start", map[string]any{"site": 3, "route": "tor"}))
	want := []apiRequest{{method: http.MethodPost, path: "/api/v1/sites/3/scans", body: `{"level":"safe","route":"tor"}`}}
	if got := actStarts(f.fakeAPI); !slices.Equal(got, want) {
		t.Fatalf("the starts sent were %+v, want %+v", got, want)
	}
}

func TestScanStartAttackWithoutConfirmationStartsNothing(t *testing.T) {
	f := newActFake(t)
	session := connect(t, f)
	actAsked(t, callTool(t, session, "scan_start", actAttack(3, "")), actQuestion)
	direct := map[string]any{"site": 3, "level": "attack"}
	actAsked(t, callTool(t, session, "scan_start", direct),
		"Start an Attack scan of Shop through a direct connection? It sends attack payloads to api.shop.example, shop.example.")
	read := []apiRequest{{method: http.MethodGet, path: "/api/v1/sites/3"}, {method: http.MethodGet, path: "/api/v1/sites/3/scans"}}
	if got := f.requests(); !slices.Equal(got, slices.Concat(read, read)) {
		t.Fatalf("the API saw %+v, want the site and its scans read for each question, and no start", got)
	}
}

func TestScanStartAttackStartsOnItsConfirmation(t *testing.T) {
	f := newActFake(t)
	session := connect(t, f)
	token := actAsked(t, callTool(t, session, "scan_start", actAttack(3, "")), actQuestion)
	actStarted(t, callTool(t, session, "scan_start", actAttack(3, token)), actScan(6, &actShop, job.Attack, scan.RouteTor))
	want := []apiRequest{{method: http.MethodPost, path: "/api/v1/sites/3/scans", body: `{"level":"attack","route":"tor","confirm_attack":true}`}}
	if got := actStarts(f.fakeAPI); !slices.Equal(got, want) {
		t.Fatalf("the starts sent were %+v, want one %+v", got, want)
	}
}

func TestScanStartRefusesAWrongConfirmation(t *testing.T) {
	f := newActFake(t)
	session := connect(t, f)
	blogs := actAsked(t, callTool(t, session, "scan_start", actAttack(4, "")),
		"Start an Attack scan of Blog through Tor? It sends attack payloads to blog.example.")
	actAskedAgain(t, callTool(t, session, "scan_start", actAttack(3, blogs)), actQuestion)

	token := actAsked(t, callTool(t, session, "scan_start", actAttack(3, "")), actQuestion)
	stamp, mac, _ := strings.Cut(token, ".")
	changed := "A"
	if mac[0] == 'A' {
		changed = "B"
	}
	actAskedAgain(t, callTool(t, session, "scan_start", actAttack(3, stamp+"."+changed+mac[1:])), actQuestion)
	if got := actStarts(f.fakeAPI); len(got) != 0 {
		t.Fatalf("the starts sent were %+v, want none", got)
	}
}

func TestScanStartRefusesAnExpiredConfirmation(t *testing.T) {
	f := newActFake(t)
	var clock atomic.Int64
	clock.Store(actQueuedAt.UnixNano())
	session := dial(t, serveAt(t, f, func() time.Time { return time.Unix(0, clock.Load()) }))
	token := actAsked(t, callTool(t, session, "scan_start", actAttack(3, "")), actQuestion)

	clock.Store(actQueuedAt.Add(24*time.Hour + time.Second).UnixNano())
	actAskedAgain(t, callTool(t, session, "scan_start", actAttack(3, token)), actQuestion)
	if got := actStarts(f.fakeAPI); len(got) != 0 {
		t.Fatalf("a confirmation past 24 hours sent %+v, want no start", got)
	}

	clock.Store(actQueuedAt.Add(24*time.Hour - time.Second).UnixNano())
	actStarted(t, callTool(t, session, "scan_start", actAttack(3, token)), actScan(6, &actShop, job.Attack, scan.RouteTor))
}

func TestScanStartAsksAgainWhenTheSiteChanged(t *testing.T) {
	f := newActFake(t)
	session := connect(t, f)
	token := actAsked(t, callTool(t, session, "scan_start", actAttack(3, "")), actQuestion)
	moved := actShop
	moved.URLs = []string{"https://api.shop.example/", "https://shop.example/", "https://admin.shop.example/"}
	moved.Hosts = []string{"api.shop.example", "shop.example", "admin.shop.example"}
	f.setSite(moved)
	actAskedAgain(t, callTool(t, session, "scan_start", actAttack(3, token)),
		"Start an Attack scan of Shop through Tor? It sends attack payloads to api.shop.example, shop.example, admin.shop.example.")
	if got := actStarts(f.fakeAPI); len(got) != 0 {
		t.Fatalf("the starts sent were %+v, want none", got)
	}
}

// Review Focus 2.
func TestScanStartConfirmationIsSpentByTheScanItStarts(t *testing.T) {
	f := newActFake(t)
	session := connect(t, f)
	token := actAsked(t, callTool(t, session, "scan_start", actAttack(3, "")), actQuestion)
	actStarted(t, callTool(t, session, "scan_start", actAttack(3, token)), actScan(6, &actShop, job.Attack, scan.RouteTor))
	if scans := f.listed(3); len(scans) != 3 || scans[0].ID != 6 || scans[0].Level != job.Attack {
		t.Fatalf("the site's scans are %+v, want the Attack scan 6 newest", scans)
	}
	actAskedAgain(t, callTool(t, session, "scan_start", actAttack(3, token)), actQuestion)
	if got := actStarts(f.fakeAPI); len(got) != 1 {
		t.Fatalf("the starts sent were %+v, want the first alone", got)
	}
}

// Review Focus 2, the confirmation sent twice at once, as a client that
// repeats a call or a model that calls in parallel sends it: one scan starts.
// The sites slot orders the two, and the record of spent confirmations
// refuses the second either way.
func TestScanStartConfirmationStartsOneScanWhenSentTwiceAtOnce(t *testing.T) {
	token := actAsked(t, callTool(t, connect(t, newActFake(t)), "scan_start", actAttack(3, "")), actQuestion)

	f := newActFake(t)
	reads := make(chan struct{}, 4)
	f.onList = func() { reads <- struct{}{} }
	// The first start waits for both calls to have read the scans, which
	// the second may do only while the first has not started its scan. A
	// second is long enough for a read nothing holds back to arrive.
	f.beforeStart = func() {
		for range 2 {
			select {
			case <-reads:
			case <-time.After(time.Second):
				return
			}
		}
	}
	session := connect(t, f)
	results := make([]*mcp.CallToolResult, 2)
	errs := make([]error, 2)
	var wg sync.WaitGroup
	for i := range results {
		wg.Go(func() {
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			results[i], errs[i] = session.CallTool(ctx, &mcp.CallToolParams{Name: "scan_start", Arguments: actAttack(3, token)})
		})
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("call %d: %v", i+1, err)
		}
	}
	if got := actStarts(f.fakeAPI); len(got) != 1 {
		t.Fatalf("two calls with one confirmation sent %d starts, want 1: %+v", len(got), got)
	}
	asked := slices.IndexFunc(results, func(res *mcp.CallToolResult) bool { return strings.HasPrefix(text(t, res), actNoFit) })
	if asked < 0 {
		t.Fatal("neither call was asked again")
	}
	actAskedAgain(t, results[asked], actQuestion)
	actStarted(t, results[1-asked], actScan(6, &actShop, job.Attack, scan.RouteTor))
}

// Review Focus 3.
func TestScanStartRefusesUnknownValues(t *testing.T) {
	f := newActFake(t)
	session := connect(t, f)
	for _, c := range []struct {
		args     map[string]any
		accepted string
	}{
		{map[string]any{"site": 3, "level": "Attack"}, "safe or attack"},
		{map[string]any{"site": 3, "level": "aggressive"}, "safe or attack"},
		{map[string]any{"site": 3, "level": "attack", "route": "onion"}, "direct or tor"},
	} {
		if got := viewRefusal(t, callTool(t, session, "scan_start", c.args)); !strings.Contains(got, c.accepted) {
			t.Errorf("scan_start(%v) says %q, want the values it takes: %s", c.args, got, c.accepted)
		}
	}
	noRequests(t, f.fakeAPI)
}

// Review Focus 3.
func TestScanStartRefusesASession(t *testing.T) {
	f := newActFake(t)
	session := connect(t, f)
	headers := []map[string]string{{"name": "Cookie", "value": "outrider_session=act-secret"}}
	for _, level := range []string{"safe", "attack"} {
		got := viewRefusal(t, callTool(t, session, "scan_start", map[string]any{"site": 3, "level": level, "headers": headers}))
		if !strings.Contains(got, "invalid arguments") || strings.Contains(got, "act-secret") {
			t.Errorf("scan_start at %s with headers says %q, want its arguments refused without the session", level, got)
		}
	}
	noRequests(t, f.fakeAPI)
}

func TestScanActCancelsAndDeletes(t *testing.T) {
	api := newFakeAPI(t)
	api.answer("POST /api/v1/scans/7/cancel", http.StatusAccepted, "")
	api.answer("DELETE /api/v1/scans/7", http.StatusNoContent, "")
	session := connect(t, api)

	var cancelled struct {
		Done string `json:"done"`
	}
	got := viewAnswer(t, callTool(t, session, "scan_act", map[string]any{"scan": 7, "action": "cancel"}))
	if err := json.Unmarshal([]byte(got), &cancelled); err != nil || !strings.Contains(cancelled.Done, "ends once its scanners stop") {
		t.Errorf("cancel answered %s, want done saying the scan ends once its scanners stop", got)
	}
	if got := viewAnswer(t, callTool(t, session, "scan_act", map[string]any{"scan": 7, "action": "delete"})); got != `{"done":"Deleted scan 7."}` {
		t.Errorf("delete answered %s", got)
	}
	want := []apiRequest{
		{method: http.MethodPost, path: "/api/v1/scans/7/cancel"},
		{method: http.MethodDelete, path: "/api/v1/scans/7"},
	}
	if got := api.requests(); !slices.Equal(got, want) {
		t.Fatalf("the API saw %+v, want %+v", got, want)
	}
}

func TestFindingActDismissesAndRestores(t *testing.T) {
	api := newFakeAPI(t)
	api.answer("POST /api/v1/sites/3/dismissals", http.StatusNoContent, "")
	restored := make(chan string, 2)
	api.handle("DELETE /api/v1/sites/3/dismissals/{fingerprint}", func(w http.ResponseWriter, r *http.Request) {
		restored <- r.PathValue("fingerprint")
		w.WriteHeader(http.StatusNoContent)
	})
	session := connect(t, api)

	dismiss := map[string]any{"site": 3, "fingerprint": actFingerprint, "action": "dismiss", "reason": "accepted risk"}
	if got := viewAnswer(t, callTool(t, session, "finding_act", dismiss)); !strings.Contains(got, `"done":`) {
		t.Errorf("dismiss answered %s, want what was done", got)
	}
	// A fingerprint that is not one stays in its path segment: escaped, a
	// slash and a question mark are part of it.
	awkward := "a/b c?d"
	for _, fp := range []string{actFingerprint, awkward} {
		if got := viewAnswer(t, callTool(t, session, "finding_act", map[string]any{"site": 3, "fingerprint": fp, "action": "restore"})); !strings.Contains(got, `"done":`) {
			t.Errorf("restore of %q answered %s, want what was done", fp, got)
		}
		if got := <-restored; got != fp {
			t.Errorf("restore of %q reached the API as %q", fp, got)
		}
	}
	// A dot segment is cleaned out of the path by the mux, which redirects
	// rather than restore anything, and a redirect is no success.
	viewRefusal(t, callTool(t, session, "finding_act", map[string]any{"site": 3, "fingerprint": "..", "action": "restore"}))

	want := []apiRequest{
		{method: http.MethodPost, path: "/api/v1/sites/3/dismissals", body: `{"fingerprint":"` + actFingerprint + `","reason":"accepted risk"}`},
		{method: http.MethodDelete, path: "/api/v1/sites/3/dismissals/" + actFingerprint},
		{method: http.MethodDelete, path: "/api/v1/sites/3/dismissals/" + awkward},
		{method: http.MethodDelete, path: "/api/v1/sites/3/dismissals/.."},
	}
	if got := api.requests(); !slices.Equal(got, want) {
		t.Fatalf("the API saw\n%+v\nwant\n%+v", got, want)
	}
}

// Each call logs one line: the tool, its outcome and how long it took, and
// nothing of what it was sent or answered.
func TestActionCallsLogNoArgumentValue(t *testing.T) {
	f := newActFake(t)
	f.answer("POST /api/v1/sites", http.StatusCreated, apiJSON(t, actShop))
	srv := serve(t, f)
	session := dial(t, srv)
	viewAnswer(t, callTool(t, session, "site_change", map[string]any{"action": "create", "name": "Shop", "urls": actShop.URLs}))
	token := actAsked(t, callTool(t, session, "scan_start", actAttack(3, "")), actQuestion)
	viewAnswer(t, callTool(t, session, "scan_start", actAttack(3, token)))

	logged := srv.log.String()
	var tools []string
	for line := range strings.Lines(logged) {
		var record map[string]any
		if err := json.Unmarshal([]byte(line), &record); err != nil {
			t.Fatalf("the log line %q is not JSON: %v", line, err)
		}
		if record["msg"] != "mcp tool call" {
			continue
		}
		keys := slices.Sorted(maps.Keys(record))
		if want := []string{"duration_ms", "level", "msg", "outcome", "time", "tool"}; !slices.Equal(keys, want) {
			t.Errorf("the line %q logs %v, want %v", line, keys, want)
		}
		if record["outcome"] != "ok" {
			t.Errorf("the line %q logs the outcome %v, want ok", line, record["outcome"])
		}
		tool, ok := record["tool"].(string)
		if !ok {
			t.Fatalf("the line %q names no tool", line)
		}
		tools = append(tools, tool)
	}
	if want := []string{"site_change", "scan_start", "scan_start"}; !slices.Equal(tools, want) {
		t.Errorf("the calls logged %v, want %v", tools, want)
	}
	for _, value := range slices.Concat(actShop.URLs, actShop.Hosts, []string{"Shop", token}) {
		if strings.Contains(logged, value) {
			t.Errorf("the log holds %q, an argument or answer of a call:\n%s", value, logged)
		}
	}
}

// brokenSpender is a record of spent confirmations whose database fails.
type brokenSpender struct{}

func (brokenSpender) Spend(context.Context, string, time.Time, time.Time) (bool, error) {
	return false, errors.New("spend a confirmation: database is locked")
}

// A call the API refused logs its outcome as refused, and one that failed in
// Outrider, as when the record of spent confirmations cannot be written, logs
// failed at WARN with its error, still with nothing of what it was sent.
func TestACallThatFailedLogsItsError(t *testing.T) {
	f := newActFake(t)
	srv := listen(t, f, brokenSpender{}, nil)
	session := dial(t, srv)
	// The fake has no site 9, so the API refuses to read it.
	viewRefusal(t, callTool(t, session, "scan_start", actAttack(9, "")))
	token := actAsked(t, callTool(t, session, "scan_start", actAttack(3, "")), actQuestion)
	viewRefusal(t, callTool(t, session, "scan_start", actAttack(3, token)))

	type line struct {
		Level   string `json:"level"`
		Msg     string `json:"msg"`
		Outcome string `json:"outcome"`
		Error   string `json:"error"`
	}
	var calls []line
	logged := srv.log.String()
	for raw := range strings.Lines(logged) {
		var l line
		if err := json.Unmarshal([]byte(raw), &l); err != nil {
			t.Fatalf("the log line %q is not JSON: %v", raw, err)
		}
		if l.Msg == "mcp tool call" {
			calls = append(calls, l)
		}
	}
	want := []line{
		{Level: "INFO", Msg: "mcp tool call", Outcome: "refused"},
		{Level: "INFO", Msg: "mcp tool call", Outcome: "ok"},
		{Level: "WARN", Msg: "mcp tool call", Outcome: "failed", Error: "record the confirmation as used: spend a confirmation: database is locked"},
	}
	if !slices.Equal(calls, want) {
		t.Errorf("the calls logged\n%+v\nwant\n%+v", calls, want)
	}
	for _, value := range slices.Concat(actShop.URLs, actShop.Hosts, []string{token}) {
		if strings.Contains(logged, value) {
			t.Errorf("the log holds %q, an argument or answer of a call:\n%s", value, logged)
		}
	}
}

// actCall calls the tool under a deadline of its own, short of the server's,
// so a call that waits on a slot nothing gives back fails the test in
// seconds.
func actCall(t *testing.T, session *mcp.ClientSession, name string, args any) *mcp.CallToolResult {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return res
}

// Review Focus 2: deleting the scan a confirmation started brings the site's
// largest scan id back to what the owner was asked about, and the record of
// spent confirmations still refuses it.
func TestScanStartConfirmationStaysSpentWhenItsScanIsDeleted(t *testing.T) {
	f := newActFake(t)
	session := connect(t, f)
	token := actAsked(t, callTool(t, session, "scan_start", actAttack(3, "")), actQuestion)
	actStarted(t, callTool(t, session, "scan_start", actAttack(3, token)), actScan(6, &actShop, job.Attack, scan.RouteTor))
	viewAnswer(t, callTool(t, session, "scan_act", map[string]any{"scan": 6, "action": "delete"}))
	if scans := f.listed(3); len(scans) != 2 || scans[0].ID != 5 {
		t.Fatalf("the site's scans are %+v, want 5 and 2 again", scans)
	}
	actAskedAgain(t, callTool(t, session, "scan_start", actAttack(3, token)), actQuestion)
	if got := actStarts(f.fakeAPI); len(got) != 1 {
		t.Fatalf("the starts sent were %+v, want the first alone", got)
	}
}

// A restart forgets nothing: a new server on the same database refuses the
// confirmation the old one spent, its scan deleted in between.
func TestScanStartConfirmationStaysSpentAcrossARestart(t *testing.T) {
	f := newActFake(t)
	path := filepath.Join(t.TempDir(), "outrider.db")
	before := dial(t, listen(t, f, spentAt(t, path), nil))
	token := actAsked(t, callTool(t, before, "scan_start", actAttack(3, "")), actQuestion)
	actStarted(t, callTool(t, before, "scan_start", actAttack(3, token)), actScan(6, &actShop, job.Attack, scan.RouteTor))
	viewAnswer(t, callTool(t, before, "scan_act", map[string]any{"scan": 6, "action": "delete"}))

	after := dial(t, listen(t, f, spentAt(t, path), nil))
	actAskedAgain(t, callTool(t, after, "scan_start", actAttack(3, token)), actQuestion)
	if got := actStarts(f.fakeAPI); len(got) != 1 {
		t.Fatalf("the starts sent were %+v, want the first alone", got)
	}
}

// The confirmation is spent before its start is sent, so a start the API
// refuses costs one more question rather than leaving a yes to use later.
func TestScanStartFailedStartLeavesTheConfirmationSpent(t *testing.T) {
	f := newActFake(t)
	f.startStatus = http.StatusConflict
	session := connect(t, f)
	token := actAsked(t, callTool(t, session, "scan_start", actAttack(3, "")), actQuestion)
	if got := viewRefusal(t, callTool(t, session, "scan_start", actAttack(3, token))); got != "the scan could not be queued" {
		t.Fatalf("the refused start says %q, want the API's words", got)
	}
	actAskedAgain(t, callTool(t, session, "scan_start", actAttack(3, token)), actQuestion)
	if got := actStarts(f.fakeAPI); len(got) != 1 {
		t.Fatalf("the starts sent were %+v, want the refused one alone", got)
	}
}

// A site change the agent sends while a confirmed attack start holds the
// sites slot reaches the API only once the start has been sent, so the API's
// start, which reads the site again, reads the start URLs the owner was
// asked about.
func TestSiteChangeWaitsForAnAttackStart(t *testing.T) {
	f := newActFake(t)
	posting, updating := make(chan struct{}), make(chan struct{})
	// Without the slot the update arrives while the start waits here, and a
	// second is long enough for it to.
	f.beforeStart = func() {
		close(posting)
		select {
		case <-updating:
		case <-time.After(time.Second):
		}
	}
	scansAtUpdate := make(chan int, 1)
	f.handle("PUT /api/v1/sites/3", func(w http.ResponseWriter, _ *http.Request) {
		scansAtUpdate <- len(f.listed(3))
		close(updating)
		f.reply(w, http.StatusOK, actShop)
	})
	session := connect(t, f)
	token := actAsked(t, callTool(t, session, "scan_start", actAttack(3, "")), actQuestion)

	results, errs := make([]*mcp.CallToolResult, 2), make([]error, 2)
	call := func(i int, name string, args map[string]any) {
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		results[i], errs[i] = session.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
	}
	var wg sync.WaitGroup
	wg.Go(func() { call(0, "scan_start", actAttack(3, token)) })
	select {
	case <-posting:
	case <-time.After(30 * time.Second):
		t.Fatal("the confirmed attack start never sent its start")
	}
	moved := map[string]any{"action": "update", "site": 3, "name": "Shop", "urls": []string{"https://admin.shop.example/"}}
	wg.Go(func() { call(1, "site_change", moved) })
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("call %d: %v", i+1, err)
		}
	}
	actStarted(t, results[0], actScan(6, &actShop, job.Attack, scan.RouteTor))
	viewAnswer(t, results[1])
	if n := <-scansAtUpdate; n != 3 {
		t.Fatalf("the update reached the API while the site had %d scans, want 3: it landed before the attack start was sent", n)
	}
}

// A call that fails while it holds the sites slot gives it back: an attack
// start of a site that does not exist, then one of a site that does.
func TestTheSitesSlotIsFreedAfterAFailure(t *testing.T) {
	f := newActFake(t)
	session := connect(t, f)
	if got := viewRefusal(t, actCall(t, session, "scan_start", actAttack(99, ""))); got != "no such site" {
		t.Fatalf("an attack start of site 99 says %q, want the API's no such site", got)
	}
	token := actAsked(t, actCall(t, session, "scan_start", actAttack(3, "")), actQuestion)
	actStarted(t, actCall(t, session, "scan_start", actAttack(3, token)), actScan(6, &actShop, job.Attack, scan.RouteTor))
}

// Review Focus 3, an argument spelled in another case or given twice:
// encoding/json would take either, and a confirmation's digest keeps both,
// so the question could name one route and the start take the other.
func TestScanStartRefusesAKeyInAnotherCaseOrGivenTwice(t *testing.T) {
	f := newActFake(t)
	session := connect(t, f)
	token := actAsked(t, callTool(t, session, "scan_start", actAttack(3, "")), actQuestion)
	for _, c := range []struct {
		args, names string
	}{
		{`{"site":3,"level":"attack","route":"tor","Route":"direct"}`, `"Route"`},
		{`{"site":3,"level":"attack","Route":"direct","route":"tor","confirm":"` + token + `"}`, `"Route"`},
		{`{"site":3,"level":"attack","route":"direct","route":"tor"}`, `"route" is given twice`},
		{`{"site":3,"level":"attack","route":"direct","route":"tor","confirm":"` + token + `"}`, `"route" is given twice`},
		{`{"site":3,"Level":"attack"}`, `"Level"`},
	} {
		got := viewRefusal(t, callTool(t, session, "scan_start", json.RawMessage(c.args)))
		if !strings.Contains(got, "invalid arguments") || !strings.Contains(got, c.names) {
			t.Errorf("scan_start(%s) says %q, want its arguments refused naming %s", c.args, got, c.names)
		}
	}
	if got := actStarts(f.fakeAPI); len(got) != 0 {
		t.Fatalf("the starts sent were %+v, want none", got)
	}
	// The confirmation was never spent, so the call it was given for starts.
	actStarted(t, callTool(t, session, "scan_start", actAttack(3, token)), actScan(6, &actShop, job.Attack, scan.RouteTor))
}
