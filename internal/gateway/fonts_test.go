package gateway

import (
	"net/http"
	"regexp"
	"strings"
	"testing"

	"github.com/PiefkePaul/mcp-oauth-gateway/internal/webui"
)

var fontURLPattern = regexp.MustCompile(`url\("([^"]+)"\)`)

// No page of the gateway loads anything from another host: the fonts come
// from the gateway itself and the Content-Security-Policy names no foreign
// source.
func TestPagesLoadNothingFromOtherHosts(t *testing.T) {
	server := newTestServer(t)
	admin := adminTestSession(t, server)
	for _, page := range []string{"/", "/account/login", "/account", "/account/2fa", "/admin"} {
		rec := browserRequest(server, http.MethodGet, page, admin, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: %d", page, rec.Code)
		}
		policy := rec.Header().Get("Content-Security-Policy")
		if !strings.Contains(policy, "font-src 'self'") || strings.Contains(policy, "http") {
			t.Fatalf("%s: the policy must allow fonts from the gateway only and name no other host: %q", page, policy)
		}
		body := rec.Body.String()
		for _, foreign := range []string{"fonts.googleapis.com", "fonts.gstatic.com", `rel="preconnect"`} {
			if strings.Contains(body, foreign) {
				t.Fatalf("%s still refers to %s", page, foreign)
			}
		}
		if !strings.Contains(body, `url("`+webui.FontsPath+`ibm-plex-sans-latin-400-normal.woff2")`) {
			t.Fatalf("%s must declare the fonts served by the gateway", page)
		}
	}
}

// Every font the pages declare is served, as a font, without a session.
func TestDeclaredFontsAreServed(t *testing.T) {
	server := newTestServer(t)
	urls := fontURLPattern.FindAllStringSubmatch(webui.FontFaces, -1)
	if len(urls) != 7 {
		t.Fatalf("expected 7 font files, got %d", len(urls))
	}
	for _, match := range urls {
		rec := browserRequest(server, http.MethodGet, match[1], nil, nil)
		if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "font/woff2" || rec.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Fatalf("%s: %d %q", match[1], rec.Code, rec.Header().Get("Content-Type"))
		}
		if !strings.HasPrefix(rec.Body.String(), "wOF2") {
			t.Fatalf("%s is not a woff2 file", match[1])
		}
		if !strings.Contains(rec.Header().Get("Cache-Control"), "max-age=") {
			t.Fatalf("%s must be cacheable: %q", match[1], rec.Header().Get("Cache-Control"))
		}
	}
	rec := browserRequest(server, http.MethodGet, webui.FontsPath+"LICENSE.txt", nil, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "SIL Open Font License") {
		t.Fatalf("the license of the fonts must be served: %d", rec.Code)
	}
}

func TestFontPathServesNothingElse(t *testing.T) {
	server := newTestServer(t)
	for _, path := range []string{
		webui.FontsPath,
		webui.FontsPath + "missing.woff2",
		webui.FontsPath + "fonts.go",
		webui.FontsPath + "../fonts.go",
		webui.FontsPath + "..%2ffonts.go",
		webui.FontsPath + "sub/ibm-plex-sans-latin-400-normal.woff2",
	} {
		rec := browserRequest(server, http.MethodGet, path, nil, nil)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("%s: %d", path, rec.Code)
		}
	}
	rec := browserRequest(server, http.MethodPost, webui.FontsPath+"ibm-plex-sans-latin-400-normal.woff2", nil, nil)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("only GET and HEAD: %d", rec.Code)
	}
}
