package auth

import (
	"net/http/httptest"
	"strings"
	"testing"
)

// The pages forbid foreign scripts, so a proxy that rewrites e-mail
// addresses (Cloudflare "Email Address Obfuscation") would leave them
// unreadable. "no-transform" keeps the proxy from touching the page.
func TestHTMLPagesForbidProxyTransforms(t *testing.T) {
	const body = `{{define "body"}}<p>{{.Email}}</p>{{end}}`

	page := httptest.NewRecorder()
	renderHTML(page, body, map[string]any{"Email": "paul@example.com"})

	redirect := httptest.NewRecorder()
	renderRedirectHTML(redirect, "Weiter", "https://client.example/callback")

	for name, rec := range map[string]*httptest.ResponseRecorder{"page": page, "redirect": redirect} {
		got := rec.Header().Get("Cache-Control")
		if !hasCacheDirective(got, "no-transform") || !hasCacheDirective(got, "no-store") {
			t.Errorf("%s: Cache-Control = %q, want no-store and no-transform", name, got)
		}
		if !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/html") {
			t.Errorf("%s: Content-Type = %q", name, rec.Header().Get("Content-Type"))
		}
	}
	if !strings.Contains(page.Body.String(), "paul@example.com") {
		t.Fatalf("page does not show the address: %s", page.Body.String())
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
