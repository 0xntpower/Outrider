package egress

import (
	"html"
	"net/http"
	"slices"
	"strconv"
	"strings"
)

// wallStatuses are the statuses a block page comes with: refused, rate
// limited, or unavailable. A body signature counts only on one of them, so a
// page that merely embeds a captcha in a form is no block.
var wallStatuses = []int{http.StatusForbidden, http.StatusTooManyRequests, http.StatusServiceUnavailable}

// blockSignatures are the block pages ClassifyBlock recognizes by their body,
// each by marks that must all appear in the body once its entities are decoded
// and it is in lower case, and named by page.
var blockSignatures = []struct {
	page  string
	marks []string
}{
	// Cloudflare's own error pages, 1020 (a firewall rule) and 1015 (rate
	// limited) among them, in its older and its current template.
	{page: "a Cloudflare block page", marks: []string{"cf-error-details"}},
	{page: "an Akamai block page", marks: []string{"access denied", "reference #"}},
	{page: "an Imperva block page", marks: []string{"incapsula incident id"}},
	{page: "a Sucuri block page", marks: []string{"sucuri website firewall"}},
	{page: "a captcha", marks: []string{"hcaptcha.com"}},
	{page: "a captcha", marks: []string{"g-recaptcha"}},
	// DataDome's.
	{page: "a captcha", marks: []string{"captcha-delivery.com"}},
}

// ClassifyBlock judges one answer from the Tor side alone (audit N3, E4: never
// against a direct copy). why names the signature, as "cloudflare challenge"
// or "403 with an Akamai block page".
//
// An answer is blocked when it carries Cloudflare's cf-mitigated: challenge,
// whatever its status, or when it is a 403, 429 or 503 whose body holds one of
// the blockSignatures. A bare 403 is not, since a site answers it to a path it
// keeps private.
func ClassifyBlock(status int, header http.Header, body []byte) (blocked bool, why string) {
	if strings.EqualFold(header.Get("Cf-Mitigated"), "challenge") {
		return true, "cloudflare challenge"
	}
	if !slices.Contains(wallStatuses, status) {
		return false, ""
	}
	// Akamai writes its reference number in entities, as Reference&#32;&#35;.
	text := strings.ToLower(html.UnescapeString(string(body)))
	for _, sig := range blockSignatures {
		if containsAll(text, sig.marks) {
			return true, strconv.Itoa(status) + " with " + sig.page
		}
	}
	return false, ""
}

// containsAll reports whether s holds every one of subs.
func containsAll(s string, subs []string) bool {
	for _, sub := range subs {
		if !strings.Contains(s, sub) {
			return false
		}
	}
	return true
}
