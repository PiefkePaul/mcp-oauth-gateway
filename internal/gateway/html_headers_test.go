package gateway

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The pages forbid foreign scripts, so a proxy that rewrites e-mail
// addresses (Cloudflare "Email Address Obfuscation") would leave them
// unreadable. "no-transform" keeps the proxy from touching the page.
func TestHTMLPagesForbidProxyTransforms(t *testing.T) {
	public := httptest.NewRecorder()
	renderPublicHTML(public, http.StatusOK, `{{define "body"}}<p>hallo</p>{{end}}`, map[string]any{})
	// Pages for signed-in users (/account/connections) and the dashboard
	// for a signed-in user go through this renderer too, so it must keep
	// no-store.
	if got := public.Header().Get("Cache-Control"); !hasCacheDirective(got, "no-transform") || !hasCacheDirective(got, "no-store") {
		t.Errorf("public page: Cache-Control = %q, want no-store and no-transform", got)
	}

	admin := httptest.NewRecorder()
	renderAdminHTML(admin, http.StatusOK, dashboardData{Title: "Admin", AdminEmail: "paul@example.com"})
	got := admin.Header().Get("Cache-Control")
	if !hasCacheDirective(got, "no-transform") || !hasCacheDirective(got, "no-store") {
		t.Errorf("admin page: Cache-Control = %q, want no-store and no-transform", got)
	}
	if !strings.Contains(admin.Body.String(), "paul@example.com") {
		t.Errorf("admin page does not show the address")
	}
}

func hasCacheDirective(header, directive string) bool {
	for _, part := range strings.Split(header, ",") {
		if strings.EqualFold(strings.TrimSpace(part), directive) {
			return true
		}
	}
	return false
}

// The connections page shows account data and a CSRF token and is rendered
// through the public renderer: it must stay out of every cache.
func TestConnectionsPageIsNotStoredOrTransformed(t *testing.T) {
	server, upstream := newOAuthTestServer(t)
	_, cookies := connectTestUser(t, server, upstream, "user@example.com")

	rec := browserRequest(server, http.MethodGet, upstreamOAuthConnectionsPath, cookies, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("connections page: %d", rec.Code)
	}
	got := rec.Header().Get("Cache-Control")
	if !hasCacheDirective(got, "no-store") || !hasCacheDirective(got, "no-transform") {
		t.Fatalf("connections page: Cache-Control = %q, want no-store and no-transform", got)
	}
}
