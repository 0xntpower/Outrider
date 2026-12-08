package scan_test

import (
	"encoding/json"
	"errors"
	"mime"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"

	"outrider/internal/egress"
	"outrider/internal/platform/torcontrol"
	"outrider/internal/report"
	"outrider/internal/scan"
	"outrider/internal/scanner/job"
	"outrider/internal/scanner/nuclei"
	"outrider/internal/scanner/testssl"
	"outrider/internal/scanner/zap"
)

// testVersion is the Outrider version the tests' scan API puts in an export.
const testVersion = "9.8.7-test"

// errorBody is the shape of every error the API answers with.
type errorBody struct {
	Error  string            `json:"error"`
	Fields map[string]string `json:"fields"`
}

// api is the scan API of the fixture's service, on a mux of its own.
type api struct {
	t   *testing.T
	mux *http.ServeMux
}

func (f *fixture) api() api {
	mux := http.NewServeMux()
	scan.Routes(mux, f.svc, testVersion)
	return api{t: f.t, mux: mux}
}

// do sends a request and returns the recorded answer. Every method but GET
// and DELETE carries Content-Type application/json, bodiless ones included,
// as the request guard in front of the mux requires.
func (a api) do(method, path, body string) *httptest.ResponseRecorder {
	a.t.Helper()
	r := httptest.NewRequestWithContext(a.t.Context(), method, path, strings.NewReader(body))
	if method != http.MethodGet && method != http.MethodDelete {
		r.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	a.mux.ServeHTTP(rec, r)
	return rec
}

func decode[T any](t *testing.T, rec *httptest.ResponseRecorder, wantStatus int) T {
	t.Helper()
	if rec.Code != wantStatus {
		t.Fatalf("status = %d, want %d (body %s)", rec.Code, wantStatus, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("Content-Type = %q, want application/json", ct)
	}
	var v T
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
		t.Fatalf("body %s: %v", rec.Body.String(), err)
	}
	return v
}

func wantError(t *testing.T, rec *httptest.ResponseRecorder, status int, msg string) {
	t.Helper()
	got := decode[errorBody](t, rec, status)
	if got.Error != msg {
		t.Fatalf("error = %q, want %q", got.Error, msg)
	}
	if got.Fields == nil || len(got.Fields) != 0 {
		t.Fatalf("fields = %v, want an empty object", got.Fields)
	}
}

func wantEmpty(t *testing.T, rec *httptest.ResponseRecorder, status int) {
	t.Helper()
	if rec.Code != status || rec.Body.Len() != 0 {
		t.Fatalf("status = %d with body %q, want %d and no body", rec.Code, rec.Body.String(), status)
	}
}

// wantReport checks that rec is an export's answer, a 200 with an HTML
// document, and returns the document.
func wantReport(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	if ct := rec.Header().Get("Content-Type"); rec.Code != http.StatusOK || ct != "text/html; charset=utf-8" {
		t.Fatalf("export = %d %s (body %.200s), want 200 text/html", rec.Code, ct, rec.Body.String())
	}
	return rec.Body.String()
}

// The 409s, one message for each action the scan's state refuses, each saying
// what to do instead.
const (
	cancelEnded  = "This scan has already ended."
	deleteActive = "Cancel the scan and wait for it to end before deleting it."
)

// msgLogout is the refusal of a session for a site whose start URLs urls are
// on a logout path.
func msgLogout(urls string) string {
	return "A scan with a session never requests a URL with logout, logoff, signout or signoff, or a variant such " +
		"as log-out or sign_out, in a path segment or query value, percent-escaped or not, and the site has start " +
		"URLs with one: " + urls + ". Change them, or start the scan without a session."
}

func sitePath(siteID int64) string {
	return "/api/v1/sites/" + strconv.FormatInt(siteID, 10) + "/scans"
}

func scanPath(id int64) string {
	return "/api/v1/scans/" + strconv.FormatInt(id, 10)
}

func TestCreateScanValidates(t *testing.T) {
	f := newFixture(t)
	a := f.api()
	secure := f.site("Shop", "https://shop.example/")
	mixed := f.site("Blog", "https://blog.example/", "http://blog.example:8080/feed")
	signoff := f.site("Corp", "https://corp.example/", "https://corp.example/release-signoff/")
	// The logout word percent-escaped, which the site decodes and the stored
	// text hides.
	escaped := f.site("Escaped", "https://corp.example/release-sign%6Fff/", "https://corp.example/a?do=log%6Fut")
	const secret = "s3ss10n-Value-7f3a9c"
	const (
		noLevel   = "Choose the scan's level, safe or attack."
		unconfirm = "An attack scan submits forms with attack payloads, which can send mail and create records " +
			"on the site. Confirm the attack to start it."
	)
	cases := []struct {
		name   string
		path   string
		body   string
		status int
		msg    string
	}{
		{"no level", sitePath(secure.ID), `{}`, http.StatusBadRequest, noLevel},
		{"an unknown level", sitePath(secure.ID), `{"level":"loud"}`, http.StatusBadRequest, noLevel},
		{"a level in capitals", sitePath(secure.ID), `{"level":"Safe"}`, http.StatusBadRequest, noLevel},
		{"attack without confirmation", sitePath(secure.ID), `{"level":"attack"}`, http.StatusBadRequest, unconfirm},
		{"attack confirmed false", sitePath(secure.ID), `{"level":"attack","confirm_attack":false}`,
			http.StatusBadRequest, unconfirm},
		{"CR and LF in a header", sitePath(secure.ID),
			`{"level":"safe","headers":[{"name":"Cookie","value":"sid=` + secret + `\r\nX-Admin: 1"}]}`,
			http.StatusBadRequest, "Session header 1: remove CR, LF, NUL and any other control character from its value, " +
				"or start the scan without a session."},
		{"LF in the second header", sitePath(secure.ID),
			`{"level":"safe","headers":[{"name":"Cookie","value":"sid=1"},{"name":"X-Token","value":"` + secret + `\nX: 1"}]}`,
			http.StatusBadRequest, "Session header 2: remove CR, LF, NUL and any other control character from its value, " +
				"or start the scan without a session."},
		{"a session on a site with an http URL", sitePath(mixed.ID),
			`{"level":"safe","headers":[{"name":"Cookie","value":"sid=` + secret + `"}]}`,
			http.StatusBadRequest, "A scan with a session runs over HTTPS only, and the site has plain HTTP URLs: " +
				mixed.URLs[1] + ". Change them to https, or start the scan without a session."},
		{"a session on a site with a URL on a logout path", sitePath(signoff.ID),
			`{"level":"safe","headers":[{"name":"Cookie","value":"sid=` + secret + `"}]}`,
			http.StatusBadRequest, msgLogout(signoff.URLs[1])},
		{"a session on a site with a percent-escaped logout path", sitePath(escaped.ID),
			`{"level":"safe","headers":[{"name":"Cookie","value":"sid=` + secret + `"}]}`,
			http.StatusBadRequest, msgLogout(escaped.URLs[0] + ", " + escaped.URLs[1])},
		{"an unknown route", sitePath(secure.ID), `{"level":"safe","route":"onion"}`, http.StatusBadRequest,
			msgNoRoute},
		{"Tor with a session", sitePath(secure.ID),
			`{"level":"safe","route":"tor","headers":[{"name":"Cookie","value":"sid=` + secret + `"}]}`,
			http.StatusBadRequest, msgTorSession},
		{"a body that is not JSON", sitePath(secure.ID), `{"level":`, http.StatusBadRequest,
			"the request body is not valid JSON"},
		{"a field the request does not take", sitePath(secure.ID), `{"level":"safe","rate":5000}`,
			http.StatusBadRequest, "the request body does not fit this request"},
		{"headers as text", sitePath(secure.ID), `{"level":"safe","headers":"Cookie: sid=` + secret + `"}`,
			http.StatusBadRequest, "the request body's headers field has the wrong type"},
		{"a site that does not exist", sitePath(mixed.ID + 100), `{"level":"safe"}`, http.StatusNotFound, "no such site"},
		{"a site id that is not a number", "/api/v1/sites/shop/scans", `{"level":"safe"}`, http.StatusNotFound,
			"no such site"},
		{"site id 0", sitePath(0), `{"level":"safe"}`, http.StatusNotFound, "no such site"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := a.do(http.MethodPost, tc.path, tc.body)
			if strings.Contains(rec.Body.String(), secret) {
				t.Fatalf("the answer %s holds the session", rec.Body.String())
			}
			wantError(t, rec, tc.status, tc.msg)
		})
	}
	for _, st := range []int64{secure.ID, mixed.ID, signoff.ID, escaped.ID} {
		if scans, err := f.store.ListForSite(t.Context(), st); err != nil || len(scans) != 0 {
			t.Fatalf("site %d has %d scans, %v, want none queued", st, len(scans), err)
		}
	}
}

// A session job never requests a URL on a logout path, so a session scan
// whose start URL is on one would leave that URL's app out of ZAP and the
// crawl and still read complete. Start refuses it, and takes the same site
// without a session and a session scan of a site's root.
func TestSessionScanOffALogoutPathOnly(t *testing.T) {
	f := newFixture(t)
	a := f.api()
	signoff := f.site("Corp", "https://corp.example/release-signoff/")
	root := f.site("Shop", "https://corp.example/")
	session := `"headers":[{"name":"Cookie","value":"sid=1"}]`
	wantError(t, a.do(http.MethodPost, sitePath(signoff.ID), `{"level":"safe",`+session+`}`), http.StatusBadRequest,
		msgLogout(signoff.URLs[0]))
	if sc := decode[scan.Scan](t, a.do(http.MethodPost, sitePath(signoff.ID), `{"level":"safe"}`), http.StatusCreated); sc.HasSession {
		t.Fatalf("the scan without a session answered %+v", sc)
	}
	if sc := decode[scan.Scan](t, a.do(http.MethodPost, sitePath(root.ID), `{"level":"safe",`+session+`}`), http.StatusCreated); !sc.HasSession {
		t.Fatalf("the session scan of the root answered %+v", sc)
	}
}

func TestScanRoutes(t *testing.T) {
	f := newFixture(t)
	a := f.api()
	shop := f.site("Shop", "https://shop.example/")
	empty := f.site("Bank", "https://bank.example/")

	// POST starts a scan, queued, with a pending run per scanner.
	rec := a.do(http.MethodPost, sitePath(shop.ID), `{"level":"safe","confirm_attack":false,"headers":[]}`)
	first := decode[scan.Scan](t, rec, http.StatusCreated)
	if first.ID < 1 || first.SiteID != shop.ID || first.Level != job.Safe || first.HasSession ||
		first.Status != scan.Queued || len(first.Runs) != len(names) || first.QueuedAt.IsZero() {
		t.Fatalf("POST answered %+v", first)
	}
	if raw := rec.Body.String(); strings.Contains(raw, "started_at") || strings.Contains(raw, "finished_at") {
		t.Fatalf("a queued scan's JSON %s has times it does not have yet", raw)
	}
	second := decode[scan.Scan](t, a.do(http.MethodPost, sitePath(shop.ID), `{"level":"attack","confirm_attack":true}`),
		http.StatusCreated)
	if second.Level != job.Attack {
		t.Fatalf("POST of an attack answered %+v", second)
	}

	// GET lists the site's scans, newest first.
	list := decode[[]scan.Scan](t, a.do(http.MethodGet, sitePath(shop.ID), ""), http.StatusOK)
	if got := ids(list); !slices.Equal(got, []int64{second.ID, first.ID}) {
		t.Fatalf("GET %s = scans %v, want %v", sitePath(shop.ID), got, []int64{second.ID, first.ID})
	}
	if list := decode[[]scan.Scan](t, a.do(http.MethodGet, sitePath(empty.ID), ""), http.StatusOK); list == nil || len(list) != 0 {
		t.Fatalf("GET the scans of a site without any = %#v, want []", list)
	}
	for _, p := range []string{sitePath(empty.ID + 100), "/api/v1/sites/shop/scans"} {
		wantError(t, a.do(http.MethodGet, p, ""), http.StatusNotFound, "no such site")
	}

	// GET one, and its findings.
	view := decode[scan.View](t, a.do(http.MethodGet, scanPath(first.ID), ""), http.StatusOK)
	if view.ID != first.ID || view.Status != scan.Queued || view.Refusals == nil || len(view.Refusals) != 0 ||
		view.OtherHosts == nil || len(view.OtherHosts) != 0 || view.ThirdParty == nil || len(view.ThirdParty) != 0 ||
		view.CoverageWarning {
		t.Fatalf("GET %s = %+v", scanPath(first.ID), view)
	}
	if got := decode[scan.FindingsView](t, a.do(http.MethodGet, scanPath(first.ID)+"/findings", ""), http.StatusOK); got.HasBaseline ||
		got.Findings == nil || len(got.Findings) != 0 || got.Fixed == nil || len(got.Fixed) != 0 || got.DismissedCount != 0 {
		t.Fatalf("GET the findings of a queued scan = %+v", got)
	}
	missing := second.ID + 100
	for _, p := range []string{scanPath(missing), scanPath(missing) + "/findings", "/api/v1/scans/0", "/api/v1/scans/x/findings"} {
		wantError(t, a.do(http.MethodGet, p, ""), http.StatusNotFound, "no such scan")
	}

	// POST cancel asks for the scan to stop, which the worker does later.
	wantEmpty(t, a.do(http.MethodPost, scanPath(first.ID)+"/cancel", ""), http.StatusAccepted)
	wantError(t, a.do(http.MethodPost, scanPath(missing)+"/cancel", ""), http.StatusNotFound, "no such scan")
	wantError(t, a.do(http.MethodPost, "/api/v1/scans/x/cancel", ""), http.StatusNotFound, "no such scan")
	finish(t, f.store, first.ID, scan.Cancelled, "")
	wantError(t, a.do(http.MethodPost, scanPath(first.ID)+"/cancel", ""), http.StatusConflict, cancelEnded)

	// DELETE removes a scan that has ended.
	wantEmpty(t, a.do(http.MethodDelete, scanPath(first.ID), ""), http.StatusNoContent)
	wantError(t, a.do(http.MethodGet, scanPath(first.ID), ""), http.StatusNotFound, "no such scan")
	wantError(t, a.do(http.MethodDelete, scanPath(first.ID), ""), http.StatusNotFound, "no such scan")
	wantError(t, a.do(http.MethodDelete, "/api/v1/scans/-1", ""), http.StatusNotFound, "no such scan")

	// A method no route takes.
	if put := a.do(http.MethodPut, scanPath(second.ID), `{}`); put.Code != http.StatusMethodNotAllowed {
		t.Fatalf("PUT %s = %d, want 405", scanPath(second.ID), put.Code)
	}

	// A store failure is a 500 that names nothing of the cause.
	if err := f.db.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	rec = a.do(http.MethodGet, scanPath(second.ID), "")
	wantError(t, rec, http.StatusInternalServerError, "internal error")
	if strings.Contains(rec.Body.String(), "sql") {
		t.Fatalf("500 body %s carries the cause", rec.Body.String())
	}
}

func TestDeleteRunningScanConflicts(t *testing.T) {
	f := newFixture(t)
	a := f.api()
	shop := f.site("Shop", "https://shop.example/")
	sc := decode[scan.Scan](t, a.do(http.MethodPost, sitePath(shop.ID), `{"level":"safe"}`), http.StatusCreated)

	wantError(t, a.do(http.MethodDelete, scanPath(sc.ID), ""), http.StatusConflict, deleteActive)
	markRunning(t, f.store, sc.ID)
	wantError(t, a.do(http.MethodDelete, scanPath(sc.ID), ""), http.StatusConflict, deleteActive)
	if got := decode[scan.View](t, a.do(http.MethodGet, scanPath(sc.ID), ""), http.StatusOK); got.Status != scan.Running {
		t.Fatalf("after the refused DELETE the scan is %v, want it running", got.Status)
	}
	finish(t, f.store, sc.ID, scan.Completed, "")
	wantEmpty(t, a.do(http.MethodDelete, scanPath(sc.ID), ""), http.StatusNoContent)
}

func TestExportRoute(t *testing.T) {
	f := newFixture(t)
	a := f.api()
	shop := f.site(`Shop "Main"; v2`, "https://shop.example/")
	at := "https://shop.example/"
	kept := fnd(zap.Name, "10038", "shop.example", at)
	hidden := fnd(nuclei.Name, "git-config", "shop.example", at)
	sc := running(t, f, shop, names, kept, hidden)
	for _, r := range []scan.Run{
		{Scanner: nuclei.Name, State: scan.RunFailed, Version: "3.4.10", Error: "nuclei exited with status 2"},
		{Scanner: testssl.Name, State: scan.RunTimedOut, Version: "3.2.1"},
		{Scanner: zap.Name, State: scan.RunCompleted, Version: "2.16.1"},
	} {
		updateRun(t, f.store, sc.ID, r)
	}
	refused := []scan.Refused{
		{Host: "cdn.example.net", Port: 443, Reason: egress.ReasonOutOfScope},
		{Host: "shop.example", Port: 443, Reason: egress.ReasonUnreachable},
		{Host: "www.shop.example", Port: 443, Reason: egress.ReasonOutOfScope},
	}
	if err := f.store.SaveRefusals(t.Context(), sc.ID, refused); err != nil {
		t.Fatalf("SaveRefusals: %v", err)
	}
	finish(t, f.store, sc.ID, scan.Completed, "")
	if err := f.findings.Dismiss(t.Context(), shop.ID, hidden.Fingerprint(), "served on purpose"); err != nil {
		t.Fatalf("Dismiss: %v", err)
	}

	rec := a.do(http.MethodGet, scanPath(sc.ID)+"/export", "")
	body := wantReport(t, rec)
	headers := map[string]string{
		"Content-Security-Policy": report.ContentSecurityPolicy + "; sandbox",
		"X-Content-Type-Options":  "nosniff",
		"Cache-Control":           "no-store",
	}
	for name, want := range headers {
		if got := rec.Header().Get(name); got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
	// The site's name holds quotes and a semicolon, and neither reaches the
	// header.
	raw := rec.Header().Get("Content-Disposition")
	disposition, params, err := mime.ParseMediaType(raw)
	file := "outrider-shop-main-v2-scan-" + strconv.FormatInt(sc.ID, 10) + ".html"
	if err != nil || disposition != "attachment" || len(params) != 1 || params["filename"] != file {
		t.Errorf("Content-Disposition = %q (%v), want an attachment named %s alone", raw, err, file)
	}

	// The scan as it was queued and ran, field by field.
	for _, want := range []string{
		`<h1>Shop &#34;Main&#34;; v2</h1>`,
		`<li class="url">https://shop.example/</li>`,
		"<dt>Level</dt><dd>Safe:",
		"<dt>Route</dt><dd>Direct</dd>",
		"<dt>Session</dt><dd>No, the scan ran logged out.</dd>",
		"<dt>Status</dt><dd>Completed</dd>",
		"by Outrider " + testVersion + "</dd>",
		`<th scope="row">nuclei</th><td>3.4.10</td><td class="result">Failed</td><td class="text">nuclei exited with status 2</td>`,
		`<th scope="row">testssl</th><td>3.2.1</td><td class="result">Timed out</td>`,
		`<th scope="row">zap</th><td>2.16.1</td><td class="result">Completed</td>`,
		"2 of 3 scanners did not complete",
		"<h2>Coverage cut short</h2>",
		`<td class="url">shop.example</td><td>443</td><td>unreachable</td>`,
		"<h2>Other hosts of the site</h2>",
		`<td class="url">www.shop.example</td><td>443</td>`,
		"<h2>Not fetched from other sites</h2>",
		`<td class="url">cdn.example.net</td><td>443</td>`,
		"<p>1 finding.</p>", "10038", "1 dismissed finding is not listed.",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the export lacks %q", want)
		}
	}
	for _, absent := range []string{"git-config", "served on purpose"} {
		if strings.Contains(body, absent) {
			t.Errorf("the export holds %q, of the dismissed finding", absent)
		}
	}
	for _, host := range []string{"cdn.example.net", "www.shop.example"} {
		if strings.Contains(body, `<td class="url">`+host+`</td><td>443</td><td>`) {
			t.Errorf("the export lists %s, which no start URL names, as cutting the scan's coverage", host)
		}
	}
	if strings.Contains(body, "Not yet") {
		t.Error("the export of a scan that ran lacks its start or end time")
	}

	// A queued scan exports too, and says it has not started.
	queued := decode[scan.Scan](t, a.do(http.MethodPost, sitePath(shop.ID), `{"level":"safe"}`), http.StatusCreated)
	if early := wantReport(t, a.do(http.MethodGet, scanPath(queued.ID)+"/export", "")); !strings.Contains(early,
		"This scan had not started when this report was made") {
		t.Errorf("a queued scan's export does not say it has not started:\n%s", early)
	}

	for _, p := range []string{scanPath(queued.ID+100) + "/export", "/api/v1/scans/0/export", "/api/v1/scans/x/export"} {
		wantError(t, a.do(http.MethodGet, p, ""), http.StatusNotFound, "no such scan")
	}
}

func TestScanResponsesNeverContainSessionValue(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		logs := captureLogs(t)
		f := newFixture(t)
		f.runWorker()
		a := f.api()
		const secret = "s3ss10n-Value-7f3a9c"
		session := `[{"name":"Cookie","value":"sid=` + secret + `"},{"name":"Authorization","value":"Bearer ` + secret + `"}]`
		shop := f.site("Shop", "https://shop.example/")
		answered := 0
		clean := func(rec *httptest.ResponseRecorder) *httptest.ResponseRecorder {
			t.Helper()
			answered++
			if strings.Contains(rec.Body.String(), secret) {
				t.Fatalf("an answer holds the session: %d %s", rec.Code, rec.Body.String())
			}
			return rec
		}

		sc := decode[scan.Scan](t, clean(a.do(http.MethodPost, sitePath(shop.ID), `{"level":"safe","headers":`+session+`}`)),
			http.StatusCreated)
		if !sc.HasSession {
			t.Fatalf("POST answered %+v, want has_session", sc)
		}
		wantError(t, clean(a.do(http.MethodPost, sitePath(shop.ID),
			`{"level":"safe","headers":[{"name":"Cookie","value":"sid=`+secret+`\r\n"}]}`)), http.StatusBadRequest,
			"Session header 1: remove CR, LF, NUL and any other control character from its value, "+
				"or start the scan without a session.")
		synctest.Wait()

		// While it runs, with the session in its jobs.
		if got := decode[scan.View](t, clean(a.do(http.MethodGet, scanPath(sc.ID), "")), http.StatusOK); got.Status != scan.Running {
			t.Fatalf("the scan is %v, want running", got.Status)
		}
		decode[[]scan.Scan](t, clean(a.do(http.MethodGet, sitePath(shop.ID), "")), http.StatusOK)
		decode[scan.FindingsView](t, clean(a.do(http.MethodGet, scanPath(sc.ID)+"/findings", "")), http.StatusOK)
		if body := wantReport(t, clean(a.do(http.MethodGet, scanPath(sc.ID)+"/export", ""))); !strings.Contains(body,
			"Yes, the scan ran logged in.") {
			t.Fatalf("the export of a scan with a session does not say so:\n%s", body)
		}
		wantEmpty(t, clean(a.do(http.MethodPost, scanPath(sc.ID)+"/cancel", "")), http.StatusAccepted)
		synctest.Wait()

		// Once it has ended, with the findings the scanners handed back.
		f.dir(zap.Name).end(t, job.Cancelled, "", fnd(zap.Name, "10038", "shop.example", "https://shop.example/"))
		for _, n := range names {
			if n != zap.Name {
				f.dir(n).end(t, job.Cancelled, "")
			}
		}
		f.advance(poll)
		if got := decode[scan.View](t, clean(a.do(http.MethodGet, scanPath(sc.ID), "")), http.StatusOK); got.Status != scan.Cancelled {
			t.Fatalf("the scan is %v, want cancelled", got.Status)
		}
		decode[[]scan.Scan](t, clean(a.do(http.MethodGet, sitePath(shop.ID), "")), http.StatusOK)
		if got := decode[scan.FindingsView](t, clean(a.do(http.MethodGet, scanPath(sc.ID)+"/findings", "")), http.StatusOK); len(got.Findings) != 1 {
			t.Fatalf("the scan has %d findings, want zap's 1", len(got.Findings))
		}
		wantReport(t, clean(a.do(http.MethodGet, scanPath(sc.ID)+"/export", "")))
		wantError(t, clean(a.do(http.MethodPost, scanPath(sc.ID)+"/cancel", "")), http.StatusConflict, cancelEnded)
		wantEmpty(t, clean(a.do(http.MethodDelete, scanPath(sc.ID), "")), http.StatusNoContent)
		wantError(t, clean(a.do(http.MethodGet, scanPath(sc.ID), "")), http.StatusNotFound, "no such scan")

		if answered != 14 {
			t.Fatalf("checked %d answers, want one of every route", answered)
		}
		if strings.Contains(logs.String(), secret) {
			t.Fatal("a log line holds the session")
		}
	})
}

// The start body's route is optional: absent is direct, and anything but
// direct or tor, null among them, is refused with the message that names the
// two.
func TestCreateScanRoute(t *testing.T) {
	f := newFixture(t)
	a := f.api()
	shop := f.site("Shop", "https://shop.example/")
	for body, want := range map[string]scan.Route{
		`{"level":"safe"}`:                  scan.RouteDirect,
		`{"level":"safe","route":"direct"}`: scan.RouteDirect,
		`{"level":"safe","route":"tor"}`:    scan.RouteTor,
	} {
		sc := decode[scan.Scan](t, a.do(http.MethodPost, sitePath(shop.ID), body), http.StatusCreated)
		if sc.Route != want || get(t, f.store, sc.ID).Route != want {
			t.Errorf("POST %s answered %+v, want a %v scan stored", body, sc, want)
		}
	}
	// A route the client sent wrong, null included, is no route at all, so a
	// scan meant for Tor never leaves from the host's own address.
	for _, body := range []string{
		`{"level":"safe","route":"onion"}`, `{"level":"safe","route":""}`, `{"level":"safe","route":"Tor"}`,
		`{"level":"safe","route":null}`, `{"level":"safe","route":5}`, `{"level":"safe","route":["tor"]}`,
	} {
		wantError(t, a.do(http.MethodPost, sitePath(shop.ID), body), http.StatusBadRequest, msgNoRoute)
	}
	if scans, err := f.store.ListForSite(t.Context(), shop.ID); err != nil || len(scans) != 3 {
		t.Fatalf("site has %d scans, %v, want the three started", len(scans), err)
	}
}

// Every answer that carries a scan carries its route.
func TestScanJSONCarriesRoute(t *testing.T) {
	f := newFixture(t)
	a := f.api()
	shop := f.site("Shop", "https://shop.example/")
	rec := a.do(http.MethodPost, sitePath(shop.ID), `{"level":"safe","route":"tor"}`)
	sc := decode[scan.Scan](t, rec, http.StatusCreated)
	for what, body := range map[string]string{
		"the start":    rec.Body.String(),
		"the list":     a.do(http.MethodGet, sitePath(shop.ID), "").Body.String(),
		"the scan":     a.do(http.MethodGet, scanPath(sc.ID), "").Body.String(),
		"another scan": a.do(http.MethodPost, sitePath(shop.ID), `{"level":"safe"}`).Body.String(),
	} {
		want := `"route":"tor"`
		if what == "another scan" {
			want = `"route":"direct"`
		}
		if !strings.Contains(body, want) {
			t.Errorf("%s answered %s, want %s", what, body, want)
		}
	}
}

// GET /api/v1/status answers the version and whether Tor has bootstrapped,
// and a control socket that cannot answer is Tor not ready, a 200 all the
// same, logged at warn.
func TestStatusRoute(t *testing.T) {
	logs := captureLogs(t)
	f := newFixture(t)
	mux := http.NewServeMux()
	scan.Routes(mux, f.svc, "1.2.3")
	cases := []struct {
		name  string
		ready bool
		err   error
		want  string
	}{
		{"ready", true, nil, `{"version":"1.2.3","tor_ready":true}`},
		{"still bootstrapping", false, nil, `{"version":"1.2.3","tor_ready":false}`},
		{"the control socket fails", false, errors.New("dial tor's control socket: no such file or directory"),
			`{"version":"1.2.3","tor_ready":false}`},
	}
	for _, c := range cases {
		f.tor.setReady(c.ready, c.err)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/status", nil))
		if got := strings.TrimSpace(rec.Body.String()); rec.Code != http.StatusOK || got != c.want ||
			rec.Header().Get("Content-Type") != "application/json" {
			t.Errorf("%s: GET /api/v1/status = %d %s %s, want 200 with %s", c.name, rec.Code,
				rec.Header().Get("Content-Type"), got, c.want)
		}
	}
	warned := 0
	for _, rec := range logs.records(t) {
		if rec["level"] == "WARN" {
			warned++
		}
	}
	if warned != 1 {
		t.Errorf("logged %d warnings, want one, for the control socket that failed", warned)
	}
}

// The UI polls the status route, so a control socket that keeps failing is
// logged once for each change of error, and once more when it fails again
// after an answer.
func TestStatusWarnsOncePerChangeOfError(t *testing.T) {
	logs := captureLogs(t)
	f := newFixture(t)
	mux := http.NewServeMux()
	scan.Routes(mux, f.svc, "1.2.3")
	gone := errors.New("dial tor's control socket: no such file or directory")
	refused := errors.New("dial tor's control socket: connection refused")
	steps := []struct {
		ready  bool
		err    error
		warned int
	}{
		{false, gone, 1}, {false, gone, 1}, {false, gone, 1},
		{false, refused, 2}, {false, refused, 2},
		{true, nil, 2}, {false, nil, 2},
		{false, refused, 3},
	}
	for i, s := range steps {
		f.tor.setReady(s.ready, s.err)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/status", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("call %d: GET /api/v1/status = %d, want 200", i, rec.Code)
		}
		if n := withMessage(logs.records(t), "cannot ask Tor whether it is ready"); n != s.warned {
			t.Fatalf("after call %d the warning was logged %d times, want %d", i, n, s.warned)
		}
	}
}

// Every answer that carries a scan carries its blocked warning and reason:
// none for a scan just started, and once the worker recorded one, the list
// and the scan's view both carry it.
func TestScanJSONCarriesTheBlockedWarning(t *testing.T) {
	f := newFixture(t)
	a := f.api()
	shop := f.site("Shop", "https://shop.example/")
	rec := a.do(http.MethodPost, sitePath(shop.ID), `{"level":"safe","route":"tor"}`)
	sc := decode[scan.Scan](t, rec, http.StatusCreated)
	if !strings.Contains(rec.Body.String(), `"blocked_warning":false,"blocked_reason":""`) {
		t.Errorf("the start answered %s, want no blocked warning and an empty reason", rec.Body.String())
	}
	markRunning(t, f.store, sc.ID)
	const reason = "Blocked through Tor at the start: https://shop.example/."
	if err := f.store.SetBlocked(t.Context(), sc.ID, reason); err != nil {
		t.Fatalf("SetBlocked: %v", err)
	}
	want := `"blocked_warning":true,"blocked_reason":"` + reason + `"`
	for what, body := range map[string]string{
		"the list": a.do(http.MethodGet, sitePath(shop.ID), "").Body.String(),
		"the scan": a.do(http.MethodGet, scanPath(sc.ID), "").Body.String(),
	} {
		if !strings.Contains(body, want) {
			t.Errorf("%s answered %s, want %s", what, body, want)
		}
	}
	if v := a.view(sc.ID); !v.BlockedWarning || v.BlockedReason != reason {
		t.Errorf("the view = %+v, want the warning and %q", v, reason)
	}
}

// The exits a Tor scan used are on its page, and never in its export.
func TestExportNeverHoldsExits(t *testing.T) {
	f := newFixture(t)
	a := f.api()
	shop := f.site("Shop", "https://shop.example/")
	sc, err := f.store.Enqueue(t.Context(), shop.ID, job.Safe, scan.RouteTor, false, shop.URLs, shop.Hosts, names)
	if err != nil {
		t.Fatalf("Enqueue: %v", err)
	}
	markRunning(t, f.store, sc.ID)
	exits := []torcontrol.Exit{exitAlpha, exitBravo, exitCharlie}
	if err := f.store.SaveExits(t.Context(), sc.ID, exits); err != nil {
		t.Fatalf("SaveExits: %v", err)
	}
	finish(t, f.store, sc.ID, scan.Completed, "")
	if got, want := a.view(sc.ID).Exits, exitsJSON(exits...); !reflect.DeepEqual(got, want) {
		t.Fatalf("the view's exits = %+v, want %+v", got, want)
	}

	body := wantReport(t, a.do(http.MethodGet, scanPath(sc.ID)+"/export", ""))
	if !strings.Contains(body, "<dt>Route</dt><dd>Through Tor</dd>") {
		t.Fatalf("the export is not of the Tor scan:\n%s", body)
	}
	for _, e := range exits {
		for _, v := range []string{e.Fingerprint, strings.ToLower(e.Fingerprint), e.Nickname, e.Address} {
			if strings.Contains(body, v) {
				t.Errorf("the export holds %q, of an exit", v)
			}
		}
	}
}
