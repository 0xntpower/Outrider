package mcptransport

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"outrider/internal/site"
)

type siteChangeArgs struct {
	Action string   `json:"action" jsonschema:"create, update or delete"`
	Site   int64    `json:"site,omitempty" jsonschema:"the site's id, for update and delete"`
	Name   string   `json:"name,omitempty" jsonschema:"the site's name, for create and update"`
	URLs   []string `json:"urls,omitempty" jsonschema:"up to 20 start URLs, each http or https, for create and update"`
}

type scanStartArgs struct {
	Site  int64  `json:"site" jsonschema:"the site's id"`
	Level string `json:"level,omitempty" jsonschema:"safe or attack, safe when left out"`
	Route string `json:"route,omitempty" jsonschema:"direct or tor, direct when left out"`
}

type scanActArgs struct {
	Scan   int64  `json:"scan" jsonschema:"the scan's id"`
	Action string `json:"action" jsonschema:"cancel or delete"`
}

type findingActArgs struct {
	Site        int64  `json:"site" jsonschema:"the site's id"`
	Fingerprint string `json:"fingerprint" jsonschema:"the finding's fingerprint"`
	Action      string `json:"action" jsonschema:"dismiss or restore"`
	Reason      string `json:"reason,omitempty" jsonschema:"why it is dismissed, for dismiss"`
}

// siteBody is the body of a site's create or update.
type siteBody struct {
	Name string   `json:"name"`
	URLs []string `json:"urls"`
}

// startBody is the body of a scan's start. It takes no session: a scan
// behind a login is started in the dashboard.
type startBody struct {
	Level         string `json:"level"`
	Route         string `json:"route"`
	ConfirmAttack bool   `json:"confirm_attack,omitempty"`
}

// dismissalBody is the body of a dismissal.
type dismissalBody struct {
	Fingerprint string `json:"fingerprint"`
	Reason      string `json:"reason"`
}

// startedJSON is scan_start's answer: the scan as the API started it, and
// the calls that follow it to its findings.
type startedJSON struct {
	Scan   json.RawMessage `json:"scan"`
	Follow string          `json:"follow"` // scans_view {"scan": N} until it has ended, then findings_view {"scan": N}
}

// doneJSON is the answer of an action the API answers with no body: what
// was done.
type doneJSON struct {
	Done string `json:"done"`
}

// actions is every tool that changes something. Each does what a dashboard
// button does, through the API in process.
func (s *server) actions() []tool {
	return []tool{
		actTool("site_change",
			"create a site from name and urls, update a site's name and urls, or delete a site with all its scans and findings.",
			hints{destructive: true}, s.siteChange),
		askTool("scan_start",
			"Start a scan of a site, safe unless level is attack, direct unless route is tor. A safe scan starts at once. "+
				"An attack scan waits for the owner's yes: the first call answers the question to ask them. "+
				"It takes no session: a scan behind a login is started in the dashboard.",
			hints{openWorld: true}, s.scanStart),
		actTool("scan_act",
			"cancel a queued or running scan, which ends once its scanners stop, or delete a scan that has ended.",
			hints{destructive: true}, s.scanAct),
		actTool("finding_act",
			"dismiss a finding on a site by its fingerprint, with an optional reason, which hides it in every scan of the site, or restore it.",
			hints{idempotent: true}, s.findingAct),
	}
}

// siteChange creates, updates or deletes a site, and answers the site the
// API saved or what was deleted. The change holds the sites slot across its
// call to the API, so it never lands between an attack start's check of the
// site and the start.
func (s *server) siteChange(ctx context.Context, _ *mcp.CallToolRequest, a siteChangeArgs) (*mcp.CallToolResult, error) {
	switch {
	case !slices.Contains([]string{"create", "update", "delete"}, a.Action):
		return failure(fmt.Sprintf("action %q is not one site_change takes: create, update or delete.", a.Action)), nil
	case a.Action == "create" && a.Site != 0:
		return failure("create makes a new site and takes no site."), nil
	case a.Action != "create" && a.Site == 0:
		return failure("update and delete name the site by its id."), nil
	case a.Action == "delete" && (a.Name != "" || len(a.URLs) > 0):
		return failure("delete takes the site alone, without name or urls."), nil
	}
	release, err := s.holdSites(ctx)
	if err != nil {
		return nil, err
	}
	defer release()
	if a.Action == "delete" {
		if _, err := s.send(ctx, http.MethodDelete, sitePath(a.Site), nil); err != nil {
			return nil, err
		}
		return answer("site_change", doneJSON{Done: "Deleted site " + strconv.FormatInt(a.Site, 10) + " with its scans and findings."})
	}
	method, path := http.MethodPost, "/api/v1/sites"
	if a.Action == "update" {
		method, path = http.MethodPut, sitePath(a.Site)
	}
	saved, err := s.send(ctx, method, path, siteBody{Name: a.Name, URLs: a.URLs})
	if err != nil {
		return nil, err
	}
	return answer("site_change", json.RawMessage(saved))
}

// scanStart starts a scan of the site. A safe scan starts at once, and an
// attack scan only on the owner's yes.
func (s *server) scanStart(ctx context.Context, req *mcp.CallToolRequest, a scanStartArgs) (*mcp.CallToolResult, error) {
	level, route := cmp.Or(a.Level, "safe"), cmp.Or(a.Route, "direct")
	switch {
	case level != "safe" && level != "attack":
		return failure(fmt.Sprintf("level %q is not one scan_start takes: safe or attack.", a.Level)), nil
	case route != "direct" && route != "tor":
		return failure(fmt.Sprintf("route %q is not one scan_start takes: direct or tor.", a.Route)), nil
	case level == "attack":
		return s.startAttack(ctx, req, a.Site, route)
	}
	return s.start(ctx, a.Site, startBody{Level: level, Route: route})
}

// startAttack starts an attack scan of the site through route on the
// owner's yes, or answers the question to put to them.
//
// It holds the sites slot from reading what the confirmation binds to the
// start it sends. The API's start reads the site again, so an agent's site
// change in between would start the scan on start URLs the owner was not
// asked about. And of two calls that carry one confirmation at once, the
// second reads the scan the first started, and finds the confirmation spent.
func (s *server) startAttack(ctx context.Context, req *mcp.CallToolRequest, siteID int64, route string) (*mcp.CallToolResult, error) {
	release, err := s.holdSites(ctx)
	if err != nil {
		return nil, err
	}
	defer release()
	st, bind, err := s.attackBind(ctx, siteID)
	if err != nil {
		return nil, err
	}
	ok, ask, err := s.confirmed(ctx, req, question(st, route), bind)
	if err != nil {
		return nil, err
	}
	if !ok {
		return ask, nil
	}
	return s.start(ctx, siteID, startBody{Level: "attack", Route: route, ConfirmAttack: true})
}

// attackBind reads the site and its scans, and answers the site with what
// the confirmation of an attack start of it binds: its start URLs, then the
// largest id among its scans, 0 for none. A site edited since the question,
// or a scan started since, asks again. A deleted scan can bring the largest
// id back down, so what keeps a confirmation from starting a second scan is
// the record confirmed keeps of it.
func (s *server) attackBind(ctx context.Context, siteID int64) (site.Site, []string, error) {
	var st site.Site
	if err := s.read(ctx, sitePath(siteID), &st); err != nil {
		return site.Site{}, nil, err
	}
	var scans []struct {
		ID int64 `json:"id"`
	}
	if err := s.read(ctx, sitePath(siteID)+"/scans", &scans); err != nil {
		return site.Site{}, nil, err
	}
	var last int64
	for _, sc := range scans {
		last = max(last, sc.ID)
	}
	return st, append(slices.Clone(st.URLs), "scans:"+strconv.FormatInt(last, 10)), nil
}

// question is what an Attack start asks the owner.
func question(st site.Site, route string) string {
	through := "a direct connection"
	if route == "tor" {
		through = "Tor"
	}
	return "Start an Attack scan of " + st.Name + " through " + through + "? It sends attack payloads to " +
		strings.Join(st.Hosts, ", ") + "."
}

// start sends the start of a scan of the site, and answers the scan with
// how to follow it.
func (s *server) start(ctx context.Context, siteID int64, body startBody) (*mcp.CallToolResult, error) {
	raw, err := s.send(ctx, http.MethodPost, sitePath(siteID)+"/scans", body)
	if err != nil {
		return nil, err
	}
	var started struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(raw, &started); err != nil {
		return nil, fmt.Errorf("decode the scan started of site %d: %w", siteID, err)
	}
	id := strconv.FormatInt(started.ID, 10)
	return answer("scan_start", startedJSON{
		Scan:   raw,
		Follow: `scans_view {"scan": ` + id + `} until it has ended, then findings_view {"scan": ` + id + `}`,
	})
}

// scanAct cancels or deletes a scan, and answers what was done.
func (s *server) scanAct(ctx context.Context, _ *mcp.CallToolRequest, a scanActArgs) (*mcp.CallToolResult, error) {
	id := strconv.FormatInt(a.Scan, 10)
	var method, path, done string
	switch a.Action {
	case "cancel":
		method, path, done = http.MethodPost, scanPath(a.Scan)+"/cancel", "Cancelling scan "+id+". It ends once its scanners stop."
	case "delete":
		method, path, done = http.MethodDelete, scanPath(a.Scan), "Deleted scan "+id+"."
	default:
		return failure(fmt.Sprintf("action %q is not one scan_act takes: cancel or delete.", a.Action)), nil
	}
	if _, err := s.send(ctx, method, path, nil); err != nil {
		return nil, err
	}
	return answer("scan_act", doneJSON{Done: done})
}

// findingAct dismisses or restores a finding on a site, and answers what was
// done.
func (s *server) findingAct(ctx context.Context, _ *mcp.CallToolRequest, a findingActArgs) (*mcp.CallToolResult, error) {
	dismissals, on := sitePath(a.Site)+"/dismissals", " on site "+strconv.FormatInt(a.Site, 10)
	var (
		err  error
		done string
	)
	switch {
	case a.Action != "dismiss" && a.Action != "restore":
		return failure(fmt.Sprintf("action %q is not one finding_act takes: dismiss or restore.", a.Action)), nil
	case a.Fingerprint == "":
		return failure("fingerprint names the finding, as findings_view gives it."), nil
	case a.Action == "dismiss":
		_, err = s.send(ctx, http.MethodPost, dismissals, dismissalBody{Fingerprint: a.Fingerprint, Reason: a.Reason})
		done = "Dismissed finding " + a.Fingerprint + on + ". It is hidden in every scan of the site."
	case a.Reason != "":
		return failure("reason is why a finding is dismissed, and restore takes none."), nil
	default:
		_, err = s.send(ctx, http.MethodDelete, dismissals+"/"+url.PathEscape(a.Fingerprint), nil)
		done = "Restored finding " + a.Fingerprint + on + "."
	}
	if err != nil {
		return nil, err
	}
	return answer("finding_act", doneJSON{Done: done})
}
